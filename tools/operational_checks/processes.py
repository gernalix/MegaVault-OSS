"""Summarize already authorized process observations, never start or signal a process."""
from __future__ import annotations

import hashlib
import math
import os
from pathlib import Path
import re
import time

from ai.observation_cache import cache, fingerprint
from .threads import ident, ref, stream

LIVE = {"started", "queued", "running", "paused", "waiting", "stopped", "blocked", "timeout"}
END = {"failed", "error", "completed", "finished", "cancelled", "exited"}
MISSING = {"unknown", "unavailable", "zombie", "vanished"}
ASK = re.compile(rb"(?im)(?:\[y/n\]|\(y/n\)|enter (?:password|passphrase)|password:|press (?:return|enter)|"
                 rb"requires? (?:user )?input|premi invio|confermare\?|attesa di input)")
FAIL = re.compile(rb"(?im)(?:^\s*(?:fatal|error|errore|exception|traceback)\b|permission denied|"
                  rb"no space left on device|exit code [1-9]\d*)")


def number(x):
    if type(x) is not int or not 0 <= x < 2**63:
        raise ValueError("invalid_counter")
    return x


def process_id(pid):
    if not 0 < number(pid) < 2**31:
        raise ValueError("invalid_process_id")
    return pid


def native(pid):
    """Observe owned Linux PIDs. A vanished process has no knowable exit status here."""
    pid = process_id(pid)
    path = Path("/proc")/str(pid)/"stat"
    try:
        with path.open("rb") as f:
            if os.fstat(f.fileno()).st_uid != os.geteuid():
                return dict(pid=pid, phase="unavailable")
            # After the last ')' the first token is state (field 3), token 19 is starttime.
            fields = f.read(65536).rsplit(b")", 1)[-1].split()
        if len(fields) < 20:
            raise ValueError("incomplete_proc_stat")
        boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
        phase = {b"T":"stopped", b"t":"stopped", b"Z":"zombie", b"X":"vanished"}.get(
            fields[0], "running")
        return {"pid": pid, "started_at": boot+"-"+str(number(int(fields[19]))), "phase":phase}
    except FileNotFoundError:
        return dict(pid=pid, phase="vanished")
    except PermissionError:
        return dict(pid=pid, phase="unavailable")


def chunk(row, previous):
    """Check a UTF-8 snapshot or a contiguous chunk. Never advance past a gap."""
    cursor = previous.get("cursor", 0)
    if "output" not in row:
        if "offset" in row:
            raise ValueError("offset_without_payload")
        return b"", None, cursor, bool(previous.get("gap"))
    if not isinstance(row["output"], str):
        raise ValueError("invalid_output")
    raw = row["output"].encode()
    start = number(row.get("offset", 0))
    marker = fingerprint([start, row["output"]])
    if previous.get("chunk") == marker:
        return b"", marker, cursor, bool(previous.get("gap"))
    if start == cursor:
        return raw, marker, cursor+len(raw), bool(previous.get("gap") and not raw)
    if start == 0 and len(raw) >= cursor and previous.get("full") == hashlib.sha256(raw[:cursor]).hexdigest():
        return raw[cursor:], marker, len(raw), False
    return b"", None, cursor, True


def observe(store, key, row, now):
    if not isinstance(row, dict):
        raise ValueError("process_required")
    pid = process_id(row["pid"])
    device = ident(row.get("device", "default"))
    phase = row.get("phase", "running")
    if phase not in LIVE | END | MISSING:
        raise ValueError("invalid_phase")
    for flag in ("requires_input", "timed_out"):
        if flag in row and type(row[flag]) is not bool:
            raise ValueError("invalid_flag")
    address = [*key, device, pid]
    slot = store.get("process-slot", address) or {}
    start = row.get("started_at")
    if start is None:
        if phase not in MISSING:
            raise ValueError("start_identity_required")
        # A lookup by PID alone can never prove completion or transfer a cursor.
        return {"pid":pid, "phase":phase, "device":ref(device), "changed":False,
                "previous_instance":slot.get("instance"), "attention":True,
                "verify_same_process":True, "outcome":"unverified", "new_bytes":0}
    if type(start) is int:
        start = str(number(start))
    identity = ref([device, pid, ident(start)])
    before = store.get("process", [*address,identity]) or {}
    changed_identity = slot.get("instance") not in (None, identity)
    raw, mark, cursor, gap = chunk(row, before)
    count = number(row.get("completed", before.get("completed",0)))
    total = row.get("total", before.get("total"))
    if total is not None and count > number(total):
        raise ValueError("inconsistent_progress")
    rc = row.get("exit_code", before.get("exit_code"))
    if rc is not None and (type(rc) is not int or not -65535 <= rc <= 65535 or phase not in END):
        raise ValueError("invalid_exit_code")
    terminal = phase in END
    failed = bool(row.get("error")) or phase in {"error","failed","cancelled"} or rc not in (None,0)
    # A connector can send a new line on an otherwise identical read. Keep attention
    # sticky until explicitly cleared, including warnings before an exit notification.
    signal = bool(FAIL.search(raw)) or failed or ("error" not in row and before.get("error",False))
    needs_input = (bool(ASK.search(raw)) or row.get("requires_input", before.get("input", False))) and not terminal
    timeout = bool(row.get("timed_out")) or phase == "timeout"
    incomplete = (gap or phase in MISSING or (terminal and rc is None)
                  or (terminal and total is not None and count != total)
                  or count < before.get("completed",0) or bool(before.get("terminal") and not terminal))
    outcome = ("failure" if failed else "unverified" if incomplete else
               "review" if signal else "success" if terminal else "pending")
    attention = bool(signal or needs_input or incomplete or timeout or phase in {"blocked","stopped"})
    state = {"phase":phase, "input":needs_input, "completed":count, "total":total, "error":signal,
             "exit_code":rc, "terminal":terminal, "outcome":outcome, "timeout":timeout, "gap":gap,
             "cursor":cursor, "error_id":ref(row.get("error")) if row.get("error") else None}
    stamp = fingerprint(state)
    changed = before.get("revision") != stamp or changed_identity
    state.update(revision=stamp, chunk=mark if mark else before.get("chunk"), full=before.get("full"))
    if "output" in row and mark and not row.get("offset") and not gap:
        state["full"] = hashlib.sha256(row["output"].encode()).hexdigest()
    if raw and row.get("offset"):
        state["full"] = None
    if gap:
        # Keep terminal flags and the previous safe position available until replay.
        state["gap"] = True
    store.put("process", [*address, identity], state)
    store.put("process-slot", address, {"instance":identity})
    event = dict(pid=pid, device=ref(device), instance=identity, phase=phase, changed=changed,
                 pid_reused=changed_identity, completed=count, total=total, exit_code=rc,
                 attention=attention, requires_input=bool(needs_input), error=bool(signal),
                 outcome=outcome, new_bytes=len(raw), next_offset=cursor, output_gap=gap,
                 verify_same_process=bool(timeout or phase in MISSING or gap or changed_identity))
    if raw:
        event.update(start_offset=cursor-len(raw), lines=len(raw.splitlines()),
                     final_newline=raw.endswith(b"\n"), sha256=hashlib.sha256(raw).hexdigest())
    if attention and "observed_at" in row:
        t = row["observed_at"]
        if type(t) not in (float,int) or not math.isfinite(t) or t < 0 or t > now:
            raise ValueError("invalid_observation_time")
        event["delay_ms"] = round((now-t)*1000)
    return event


def run(args, now=None):
    now = time.time() if now is None else now
    key = [ident(args.since), "client" if args.stdin else "native"]
    if args.stdin:
        data = stream()
        rows = data.get("processes", [data] if "pid" in data else [])
    else:
        if len(set(args.pid)) != len(args.pid) or len(args.pid) > 256:
            raise ValueError("invalid_pid_list")
        rows = [native(pid) for pid in args.pid]
    if not isinstance(rows, list) or not rows or len(rows) > 1024:
        raise ValueError("invalid_batch")
    with cache(args.state_dir) as store:
        events = [observe(store,key,r,now) for r in rows]
        signals = [v for v in events if v["changed"] or v["attention"]]
        urgent = [v for v in events if v["attention"]]
        # Include verified terminal changes and urgent conditions immediately.
        saved = store.get("process-counts", key) or {}
        metrics = dict(reads=len(events), empty=sum(not v["new_bytes"] for v in events),
                       suppressed=len(events)-len(signals), attention=len(urgent),
                       progress=sum(v["changed"] and not v["attention"] for v in events),
                       bytes=sum(v["new_bytes"] for v in events),
                       errors=sum(bool(v.get("error")) for v in events),
                       interactions=sum(bool(v.get("requires_input")) for v in events))
        totals = {k:saved.get(k,0)+v for k,v in metrics.items()}
        store.put("process-counts", key, totals)
    return dict(status="REVIEW" if urgent else "OK", changes=signals, cursor=args.since,
                metrics=metrics, totals=totals, starts=0, signals_sent=0)


def register(sub):
    p = sub.add_parser("stato-processi", help="Summarize selected PIDs or connector observations")
    p.add_argument("--since", required=True, help="Local cursor name, e.g. export1")
    p.add_argument("--summary", action="store_true", required=True)
    source = p.add_mutually_exclusive_group(required=True)
    source.add_argument("--stdin", action="store_true", help="Object or processes array in an object")
    source.add_argument("--pid", type=int, action="append", help="Repeat for each owned local PID")
    p.set_defaults(handler=run)
