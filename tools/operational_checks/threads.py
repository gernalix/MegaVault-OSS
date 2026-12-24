"""Read local Codex turn metadata or compact updates from an authorized client."""
from __future__ import annotations

import json
import re
import sqlite3
import sys
import time
from contextlib import closing
from pathlib import Path

from ai.observation_cache import cache, fingerprint

SAFE_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,159}\Z")
ACTIVE = {"active", "inProgress", "in_progress", "running", "pending", "queued", "waiting"}
DONE = {"completed", "failed", "error", "interrupted", "cancelled", "aborted", "canceled", "done"}
STATES = ACTIVE | DONE | {"idle", "needs_input", "blocked", "unknown", "notLoaded", "paused"}


def ident(value):
    if not isinstance(value, str) or not SAFE_ID.fullmatch(value):
        raise ValueError("invalid_reference")
    return value


def state(value):
    if isinstance(value, dict):
        value = value.get("type")
    return value if isinstance(value, str) and value in STATES else "unknown"


def stream():
    raw = sys.stdin.read(2_000_001)
    if not raw or len(raw) > 2_000_000:
        raise ValueError("invalid_snapshot_size")
    data = json.loads(raw)
    if not isinstance(data, dict):
        raise ValueError("object_required")
    return data


def ref(value):
    return fingerprint(value)[:20] if value is not None else None


def client_row(row):
    """Project metadata and public-message revisions. Discard all text and tool bodies."""
    if not isinstance(row, dict):
        raise ValueError("invalid_thread")
    thread = row.get("thread", row)
    tid = ident(thread.get("id") or thread.get("threadId"))
    turns = row.get("turns", thread.get("turns", []))
    last = max(turns, key=lambda x: x.get("startedAt") or 0, default={})
    messages = [m for m in last.get("items", []) if m.get("type") in {"agentMessage","userMessage"}]
    visible = messages[-1] if messages else {}
    latest = visible.get("id", thread.get("last_message_id"))
    revision = [latest, thread.get("revision"), thread.get("updatedAt"),
                visible.get("phase"), visible.get("text"), visible.get("content")]
    progress = state(last.get("status", thread.get("status")))
    if thread.get("blocked") or state(thread.get("status")) in {"blocked", "needs_input", "failed", "error"}:
        progress = "blocked" if thread.get("blocked") else state(thread.get("status"))
    final = bool(visible.get("type") == "agentMessage" and visible.get("phase") == "final")
    return {"id": tid, "status": progress, "turn": ref(last.get("id", thread.get("last_turn_id"))),
            "owner": ref(thread.get("owner") or thread.get("hostId")), "message": ref(latest),
            "revision": ref(revision), "blocker": ref(thread.get("blocked")),
            "evidence": ref(thread.get("evidence_id") or (latest if final else None))}


def native_rows(path, ids):
    uri = path.expanduser().resolve(strict=True).as_uri() + "?mode=ro"
    out = []
    with closing(sqlite3.connect(uri, uri=True, timeout=3)) as db:
        db.execute("PRAGMA query_only=ON")
        db.execute("BEGIN")
        db.row_factory = sqlite3.Row
        for tid in ids:
            row = db.execute(
                "SELECT turn_id,status,final_agent_item_id,completed_at,error_json IS NOT NULL AS error "
                "FROM thread_turns WHERE thread_id=? ORDER BY rollout_ordinal DESC LIMIT 1", (tid,)).fetchone()
            if row is None:
                out.append({"id": tid, "status": "unknown", "owner": "desktop", "evidence": None})
                continue
            # The native projection increments updated_at_ordinal for corrected visible items.
            msg = db.execute(
                "SELECT item_id, updated_at_ordinal, item_type, completed_at_ms FROM thread_items "
                "WHERE thread_id=? AND turn_id=? AND item_type IN ('agentMessage','userMessage') "
                "ORDER BY rollout_ordinal DESC LIMIT 1", (tid, row["turn_id"])).fetchone()
            out.append(dict(id=tid, status=state(row["status"]), turn=ref(row["turn_id"]),
                            message=ref(msg["item_id"]) if msg else None,
                            revision=ref([tuple(msg) if msg else None, row["completed_at"]]),
                            owner="desktop", blocker=bool(row["error"]),
                            evidence=ref(row["final_agent_item_id"]) if row["completed_at"] else None))
    return out


def run(args, now=None):
    now = time.time() if now is None else now
    key = [ident(args.since), "client" if args.stdin else str(args.history.expanduser().absolute())]
    if args.deadline is not None and args.deadline <= 0:
        raise ValueError("invalid_deadline")
    if args.stdin and args.thread:
        raise ValueError("choose_one_source")
    data = stream() if args.stdin else {}
    events = data.get("threads", [data] if ("thread" in data or "id" in data) else [])
    timeout = bool(args.timeout or data.get("timedOut") or data.get("timed_out")) and not events
    if args.timeout and args.stdin and events:
        raise ValueError("ambiguous_timeout")
    with cache(args.state_dir) as store:
        meta = store.get("thread-clock", key) or {"timeouts": 0}
        expired = args.deadline is not None and now >= args.deadline
        if (timeout or (expired and not events)) and not args.force:
            meta["timeouts"] = min(7, meta["timeouts"]+1)
            store.put("thread-clock", key, meta)
            delay = min(120, 2**meta["timeouts"])
            if args.deadline is not None:
                delay = min(delay, max(0, int(args.deadline-now)))
            return dict(status="DEADLINE" if expired else "NO_EVENT", changes=[],
                        retry_after=delay, history_reads=0, cursor=args.since)
        if args.stdin:
            if not isinstance(events, list) or not events or len(events) > 256:
                raise ValueError("invalid_thread_list")
            rows = [client_row(e) for e in events]
        else:
            ids = [ident(tid) for tid in args.thread]
            if not ids or len(ids) > 256:
                raise ValueError("specify_thread_ids")
            rows = native_rows(args.history, ids)
        if len({r["id"] for r in rows}) != len(rows):
            raise ValueError("duplicate_thread")
        changed = []
        any_change = False
        incomplete = False
        for item in rows:
            address = [*key, item["id"]]
            stamp = fingerprint(item)
            previous = store.get("thread", address)
            any_change |= previous != stamp
            if item["status"] == "unknown":
                incomplete = True
            if previous != stamp or args.force or not args.changed_only:
                changed.append({**item, "changed": previous != stamp,
                                "verify_result": item["status"] in DONE})
            store.put("thread", address, stamp)
        quiet = 0 if any_change else min(7, meta["timeouts"]+1)
        store.put("thread-clock", key, {"timeouts": quiet})
        delay = min(120, 2**quiet)
        if args.deadline is not None:
            delay = min(delay, max(0, int(args.deadline-now)))
    return dict(status="PARTIAL" if incomplete else "DEADLINE" if expired else "OK",
                changes=changed, cursor=args.since, checked=len(rows), retry_after=delay,
                history_reads=0, metadata_reads=0 if args.stdin else len(rows))


def register(sub):
    p = sub.add_parser("stato-incarichi", help="Read selected thread metadata or a client snapshot")
    p.add_argument("--since", required=True, help="Local cursor name, e.g. build1")
    p.add_argument("--thread", action="append", default=[], help="Repeat for each assigned Desktop thread")
    p.add_argument("--history", type=Path, default=Path("~/.codex/thread_history_1.sqlite"))
    p.add_argument("--stdin", action="store_true", help="One JSON object or threads list in an object")
    p.add_argument("--timeout", action="store_true", help="No event arrived. Do not query threads")
    p.add_argument("--deadline", type=int, help="Unix seconds. Never extend the wait beyond this point")
    p.add_argument("--changed-only", action="store_true")
    p.add_argument("--force", action="store_true", help="Explicit user refresh of selected sources")
    p.set_defaults(handler=run)
