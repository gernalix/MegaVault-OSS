"""Versioned command declarations and single-writer catalog ingestion."""
from __future__ import annotations

import argparse
import fcntl
import hashlib
import json
import os
import re
import shlex
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .runtime_db import CANONICAL_LOCK, is_canonical_database


CONTRACT_VERSION = "megavault.command/v1"
MANIFEST_RELATIVE = Path(".megavault/commands-v1.json")
SAFE_TOKEN = re.compile(r"^[A-Za-z0-9_@%+=:,./-]+$")
SHELL_MARKERS = (";", "&&", "||", "`", "$(", "${", "\n", "\r", "\x00")
INPUT_TYPES = {"string", "integer", "number", "boolean", "path", "enum"}
IDEMPOTENCY = {"read_only", "idempotent", "non_idempotent"}
STATES = {"enabled", "disabled", "tombstone"}
RISKS = {"low", "medium", "high"}


def now() -> str:
    return datetime.now(timezone.utc).isoformat()


def canonical_json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def digest(value: Any) -> str:
    return hashlib.sha256(canonical_json(value).encode("utf-8")).hexdigest()


def _columns(conn: sqlite3.Connection, table: str) -> set[str]:
    return {str(row[1]) for row in conn.execute(f"pragma table_info({table})")}


def ensure_schema(conn: sqlite3.Connection) -> bool:
    """Add the command contract around the existing project_operations owner."""
    changed = False
    additions = (
        ("display_title", "TEXT NOT NULL DEFAULT ''"),
        ("owner", "TEXT"),
        ("contract_version", "TEXT"),
        ("entrypoint", "TEXT"),
        ("argv_json", "TEXT"),
        ("input_schema_json", "TEXT"),
        ("prerequisites_json", "TEXT"),
        ("timeout_seconds", "INTEGER"),
        ("idempotency", "TEXT"),
        ("enabled_status", "TEXT"),
        ("provenance_json", "TEXT"),
        ("source_digest", "TEXT"),
        ("tombstoned_at", "TEXT"),
    )
    existing = _columns(conn, "project_operations")
    for name, declaration in additions:
        if name not in existing:
            conn.execute(f"alter table project_operations add column {name} {declaration}")
            changed = True
    before = conn.total_changes
    # Neutral metadata for old declarations lacking an authored title; never
    # infer behavior from technical keys or change execution authority.
    conn.execute("update project_operations set display_title='Comando registrato · CMD'||operation_id where trim(coalesce(display_title,''))=''")
    statements = (
        """CREATE TRIGGER IF NOT EXISTS command_title_after_insert
          AFTER INSERT ON project_operations WHEN trim(coalesce(NEW.display_title,''))=''
          BEGIN UPDATE project_operations SET display_title='Comando registrato · CMD'||NEW.operation_id
          WHERE operation_id=NEW.operation_id; END""",
        """CREATE TRIGGER IF NOT EXISTS command_title_preserve
          AFTER UPDATE OF display_title ON project_operations WHEN trim(coalesce(NEW.display_title,''))=''
          BEGIN UPDATE project_operations SET display_title=CASE WHEN trim(coalesce(OLD.display_title,''))<>''
          THEN OLD.display_title ELSE 'Comando registrato · CMD'||NEW.operation_id END
          WHERE operation_id=NEW.operation_id; END""",
        """CREATE TABLE IF NOT EXISTS command_catalog_events (
          event_id TEXT PRIMARY KEY,
          project_id INTEGER NOT NULL REFERENCES projects(project_id) ON UPDATE CASCADE ON DELETE RESTRICT,
          operation_key TEXT NOT NULL,
          action TEXT NOT NULL CHECK(action IN ('upsert','tombstone')),
          contract_version TEXT NOT NULL CHECK(contract_version='megavault.command/v1'),
          payload_json TEXT NOT NULL,
          payload_sha256 TEXT NOT NULL CHECK(length(payload_sha256)=64),
          source_ref TEXT NOT NULL,
          source_commit TEXT,
          occurred_at TEXT NOT NULL,
          ingested_at TEXT NOT NULL,
          status TEXT NOT NULL CHECK(status IN ('applied','duplicate','rejected')),
          operation_id INTEGER REFERENCES project_operations(operation_id) ON UPDATE CASCADE ON DELETE RESTRICT,
          error TEXT
        )""",
        """CREATE INDEX IF NOT EXISTS idx_command_events_project
          ON command_catalog_events(project_id, operation_key, ingested_at)""",
        """CREATE INDEX IF NOT EXISTS idx_project_operations_contract
          ON project_operations(project_id, enabled_status, source_digest)""",
        """CREATE TABLE IF NOT EXISTS command_catalog_revisions (
          revision_id INTEGER PRIMARY KEY AUTOINCREMENT,
          operation_id INTEGER NOT NULL REFERENCES project_operations(operation_id) ON UPDATE CASCADE ON DELETE RESTRICT,
          event_id TEXT NOT NULL UNIQUE REFERENCES command_catalog_events(event_id) ON UPDATE CASCADE ON DELETE RESTRICT,
          action TEXT NOT NULL CHECK(action IN ('create','update','tombstone')),
          payload_sha256 TEXT NOT NULL CHECK(length(payload_sha256)=64),
          payload_json TEXT NOT NULL,
          recorded_at TEXT NOT NULL
        )""",
        """CREATE INDEX IF NOT EXISTS idx_command_revisions_operation
          ON command_catalog_revisions(operation_id, revision_id)""",
        """CREATE TRIGGER IF NOT EXISTS project_operations_no_delete
          BEFORE DELETE ON project_operations BEGIN
          SELECT RAISE(ABORT,'command identity is permanent; tombstone instead');
          END""",
        """CREATE TRIGGER IF NOT EXISTS project_operations_tombstone_final
          BEFORE UPDATE OF enabled_status ON project_operations
          WHEN OLD.enabled_status='tombstone' AND NEW.enabled_status<>'tombstone' BEGIN
          SELECT RAISE(ABORT,'command tombstone is final');
          END""",
    )
    for statement in statements:
        conn.execute(statement)
    return changed or conn.total_changes > before


def _safe_token(value: Any, field: str, *, relative: bool = False) -> str:
    if not isinstance(value, str) or not value or not SAFE_TOKEN.fullmatch(value):
        raise ValueError(f"unsafe_{field}")
    if any(marker in value for marker in SHELL_MARKERS):
        raise ValueError(f"unsafe_{field}")
    parts = Path(value).parts
    if ".." in parts or value.startswith("~") or (relative and Path(value).is_absolute()):
        raise ValueError(f"unsafe_{field}")
    return value


def _validate_input_schema(value: Any) -> dict[str, Any]:
    if not isinstance(value, dict) or set(value) - {"type", "properties", "required", "additionalProperties"}:
        raise ValueError("input_schema_invalid")
    if value.get("type") != "object" or value.get("additionalProperties") is not False:
        raise ValueError("input_schema_must_be_closed_object")
    properties = value.get("properties", {})
    required = value.get("required", [])
    if not isinstance(properties, dict) or not isinstance(required, list) or not all(isinstance(x, str) for x in required):
        raise ValueError("input_schema_invalid")
    if set(required) - set(properties):
        raise ValueError("input_schema_required_unknown")
    for name, spec in properties.items():
        _safe_token(name, "input_name")
        if not isinstance(spec, dict) or spec.get("type") not in INPUT_TYPES:
            raise ValueError("input_schema_type_invalid")
        allowed = {"type", "description", "enum", "minimum", "maximum", "pattern"}
        if set(spec) - allowed:
            raise ValueError("input_schema_keyword_invalid")
        if spec.get("type") == "enum" and (not isinstance(spec.get("enum"), list) or not spec["enum"]):
            raise ValueError("input_schema_enum_invalid")
        if "pattern" in spec and not isinstance(spec["pattern"], str):
            raise ValueError("input_schema_pattern_invalid")
    return value


def validate_manifest_data(raw: Any, *, source_ref: str = "manifest") -> dict[str, Any]:
    if not isinstance(raw, dict) or set(raw) != {"contract_version", "project_id", "owner", "commands"}:
        raise ValueError("manifest_shape_invalid")
    if raw["contract_version"] != CONTRACT_VERSION:
        raise ValueError("contract_version_invalid")
    if not isinstance(raw["project_id"], int) or raw["project_id"] <= 0:
        raise ValueError("project_id_invalid")
    owner = _safe_token(raw["owner"], "owner")
    if not isinstance(raw["commands"], list):
        raise ValueError("commands_invalid")
    keys: set[str] = set()
    commands: list[dict[str, Any]] = []
    required = {
        "key", "host_scope", "entrypoint", "argv", "input_schema", "working_directory",
        "prerequisites", "timeout_seconds", "idempotency", "risk", "state", "description",
    }
    for item in raw["commands"]:
        if not isinstance(item, dict) or set(item) - {"display_title"} != required:
            raise ValueError("command_shape_invalid")
        if "display_title" in item:
            from .command_titles import validate_title
            validate_title(item["display_title"])
        key = _safe_token(item["key"], "command_key")
        if key in keys:
            raise ValueError("command_key_duplicate")
        keys.add(key)
        entrypoint = _safe_token(item["entrypoint"], "entrypoint")
        host_scope = _safe_token(item["host_scope"], "host_scope")
        workdir = _safe_token(item["working_directory"], "working_directory", relative=True)
        argv = item["argv"]
        if not isinstance(argv, list) or not all(isinstance(x, str) and "\x00" not in x and "\n" not in x and "\r" not in x for x in argv):
            raise ValueError("argv_invalid")
        if any(any(marker in arg for marker in SHELL_MARKERS[:-3]) for arg in argv):
            raise ValueError("argv_shell_syntax_forbidden")
        prerequisites = item["prerequisites"]
        if not isinstance(prerequisites, list) or not all(isinstance(x, str) and x.strip() for x in prerequisites):
            raise ValueError("prerequisites_invalid")
        timeout = item["timeout_seconds"]
        if not isinstance(timeout, int) or not 1 <= timeout <= 86400:
            raise ValueError("timeout_invalid")
        if item["idempotency"] not in IDEMPOTENCY or item["risk"] not in RISKS or item["state"] not in STATES:
            raise ValueError("command_enum_invalid")
        if not isinstance(item["description"], str) or not item["description"].strip():
            raise ValueError("description_invalid")
        command = {
            **item,
            "key": key,
            "host_scope": host_scope,
            "entrypoint": entrypoint,
            "working_directory": workdir,
            "input_schema": _validate_input_schema(item["input_schema"]),
            "owner": owner,
            "project_id": raw["project_id"],
            "contract_version": CONTRACT_VERSION,
            "source_ref": source_ref,
        }
        command["source_digest"] = digest({key: value for key, value in command.items() if key not in {"source_ref", "display_title"}})
        commands.append(command)
    return {"contract_version": CONTRACT_VERSION, "project_id": raw["project_id"], "owner": owner, "commands": commands}


def load_manifest(path: Path) -> dict[str, Any]:
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"manifest_unreadable:{exc}") from exc
    return validate_manifest_data(raw, source_ref=str(path))


def build_events(manifest: dict[str, Any], *, source_commit: str | None = None, occurred_at: str | None = None) -> list[dict[str, Any]]:
    stamp = occurred_at or now()
    events: list[dict[str, Any]] = []
    for command in manifest["commands"]:
        action = "tombstone" if command["state"] == "tombstone" else "upsert"
        payload_sha256 = digest({k: v for k, v in command.items() if k not in {"source_ref", "source_digest"}})
        identity = {"project_id": manifest["project_id"], "operation_key": command["key"], "action": action, "payload_sha256": payload_sha256}
        events.append({
            "event_id": "CE-" + digest(identity)[:32],
            "contract_version": CONTRACT_VERSION,
            "project_id": manifest["project_id"],
            "operation_key": command["key"],
            "action": action,
            "payload": command,
            "payload_sha256": payload_sha256,
            "source_ref": command["source_ref"],
            "source_commit": source_commit,
            "occurred_at": stamp,
        })
    return events


def validate_event(raw: Any) -> dict[str, Any]:
    required = {"event_id", "contract_version", "project_id", "operation_key", "action", "payload", "payload_sha256", "source_ref", "source_commit", "occurred_at"}
    if not isinstance(raw, dict) or set(raw) != required:
        raise ValueError("event_shape_invalid")
    if raw["contract_version"] != CONTRACT_VERSION or raw["action"] not in {"upsert", "tombstone"}:
        raise ValueError("event_contract_invalid")
    payload = raw["payload"]
    payload_for_digest = {key: value for key, value in payload.items() if key not in {"source_digest", "source_ref"}} if isinstance(payload, dict) else None
    if not isinstance(payload, dict) or digest(payload_for_digest) != raw["payload_sha256"] or payload.get("source_digest") != digest({k: v for k, v in payload_for_digest.items() if k != "display_title"}):
        raise ValueError("event_payload_digest_mismatch")
    if payload.get("project_id") != raw["project_id"] or payload.get("key") != raw["operation_key"]:
        raise ValueError("event_identity_mismatch")
    manifest = {"contract_version": CONTRACT_VERSION, "project_id": raw["project_id"], "owner": payload.get("owner"), "commands": [{k: payload[k] for k in (
        "key", "host_scope", "entrypoint", "argv", "input_schema", "working_directory", "prerequisites", "timeout_seconds", "idempotency", "risk", "state", "description"
    )}]}
    if "display_title" in payload:
        manifest["commands"][0]["display_title"] = payload["display_title"]
    checked = validate_manifest_data(manifest, source_ref=raw["source_ref"])["commands"][0]
    if digest({k: v for k, v in checked.items() if k not in {"source_ref", "source_digest"}}) != raw["payload_sha256"]:
        raise ValueError("event_payload_not_canonical")
    expected = "CE-" + digest({"project_id": raw["project_id"], "operation_key": raw["operation_key"], "action": raw["action"], "payload_sha256": raw["payload_sha256"]})[:32]
    if raw["event_id"] != expected:
        raise ValueError("event_id_invalid")
    try:
        occurred = datetime.fromisoformat(raw["occurred_at"])
    except (TypeError, ValueError) as exc:
        raise ValueError("event_occurred_at_invalid") from exc
    if occurred.utcoffset() != timezone.utc.utcoffset(occurred):
        raise ValueError("event_occurred_at_not_utc")
    if raw["source_commit"] is not None and (not isinstance(raw["source_commit"], str) or not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", raw["source_commit"])):
        raise ValueError("event_source_commit_invalid")
    if (raw["action"] == "tombstone") != (payload["state"] == "tombstone"):
        raise ValueError("event_action_state_mismatch")
    return {**raw, "payload": checked}


def emit_manifest(manifest_path: Path, outbox: Path, source_commit: str | None) -> dict[str, Any]:
    manifest = load_manifest(manifest_path)
    outbox.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(outbox, 0o700)
    created = unchanged = 0
    manifest_stamp = datetime.fromtimestamp(manifest_path.stat().st_mtime, timezone.utc).isoformat()
    for event in build_events(manifest, source_commit=source_commit, occurred_at=manifest_stamp):
        path = outbox / f"{event['event_id']}.json"
        if path.exists():
            try:
                existing = validate_event(json.loads(path.read_text(encoding="utf-8")))
            except (ValueError, KeyError) as exc:
                raise ValueError("outbox_event_collision") from exc
            # A reconstructed worktree has different file timestamps. Preserve
            # the original event and compare the payload and source evidence.
            if existing != {**event, "occurred_at": existing["occurred_at"]}:
                raise ValueError("outbox_event_collision")
            unchanged += 1
            continue
        payload = json.dumps(event, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(payload)
        created += 1
    return {"status": "PASS", "created": created, "unchanged": unchanged, "outbox": str(outbox)}


def _lock_path(db_path: Path) -> Path:
    if is_canonical_database(db_path):
        return CANONICAL_LOCK
    return db_path.with_suffix(db_path.suffix + ".command-catalog.lock")


def ingest_events(db_path: Path, event_paths: list[Path]) -> dict[str, Any]:
    events = [validate_event(json.loads(path.read_text(encoding="utf-8"))) for path in sorted(event_paths)]
    lock_path = _lock_path(db_path)
    lock_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    applied = duplicate = 0
    receipts: list[dict[str, Any]] = []
    with lock_path.open("a+", encoding="utf-8") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        conn = sqlite3.connect(db_path)
        conn.execute("pragma foreign_keys=on")
        try:
            conn.execute("begin immediate")
            ensure_schema(conn)
            for event in events:
                existing_event = conn.execute("select payload_sha256,operation_id from command_catalog_events where event_id=?", (event["event_id"],)).fetchone()
                if existing_event:
                    if existing_event[0] != event["payload_sha256"]:
                        raise ValueError("event_id_collision")
                    duplicate += 1
                    receipts.append({"event_id": event["event_id"], "status": "duplicate", "operation_id": existing_event[1]})
                    continue
                project = conn.execute("select slug,name from projects where project_id=?", (event["project_id"],)).fetchone()
                if not project:
                    raise ValueError("project_not_registered")
                payload = event["payload"]
                if payload["owner"].casefold() not in {str(project[0]).casefold(), str(project[1]).casefold()}:
                    raise ValueError("project_owner_mismatch")
                row = conn.execute("select operation_id,execution_allowed,source_digest,enabled_status from project_operations where project_id=? and operation=?", (event["project_id"], event["operation_key"])).fetchone()
                if event["action"] == "tombstone" and not row:
                    raise ValueError("cannot_tombstone_unknown_command")
                if row and row[3] == "tombstone" and event["action"] != "tombstone":
                    raise ValueError("command_tombstone_final")
                stamp = now()
                display = shlex.join([payload["entrypoint"], *payload["argv"]])
                provenance = canonical_json({"source_ref": event["source_ref"], "source_commit": event["source_commit"], "event_id": event["event_id"]})
                if row:
                    operation_id, execution_allowed, old_digest, _old_status = row
                    # Execution authority is for one reviewed definition only.
                    # A manifest update must be authorized again.
                    execution_allowed = execution_allowed if old_digest == payload["source_digest"] else 0
                    conn.execute(
                        """update project_operations set command=?,scope=?,host=?,workdir=?,risk_level=?,notes=?,
                           source_kind='manual',source_ref=?,last_seen=?,owner=?,contract_version=?,entrypoint=?,
                           argv_json=?,input_schema_json=?,prerequisites_json=?,timeout_seconds=?,idempotency=?,
                           enabled_status=?,provenance_json=?,source_digest=?,tombstoned_at=?,execution_allowed=?
                           where operation_id=?""",
                        (display,payload["description"],payload["host_scope"],payload["working_directory"],payload["risk"],
                         "Declared command contract; execution authorization remains separate.",event["source_ref"],stamp,payload["owner"],
                         CONTRACT_VERSION,payload["entrypoint"],canonical_json(payload["argv"]),canonical_json(payload["input_schema"]),
                         canonical_json(payload["prerequisites"]),payload["timeout_seconds"],payload["idempotency"],payload["state"],
                         provenance,payload["source_digest"],stamp if event["action"]=="tombstone" else None,
                         0 if event["action"]=="tombstone" else execution_allowed,operation_id),
                    )
                    revision_action = "tombstone" if event["action"] == "tombstone" else "update"
                else:
                    cur = conn.execute(
                        """insert into project_operations(project_id,operation,command,scope,host,workdir,risk_level,notes,
                           source_kind,source_ref,execution_allowed,last_seen,owner,contract_version,entrypoint,argv_json,
                           input_schema_json,prerequisites_json,timeout_seconds,idempotency,enabled_status,provenance_json,source_digest,tombstoned_at)
                           values(?,?,?,?,?,?,?,?,'manual',?,0,?,?,?,?,?,?,?,?,?,?,?,?,null)""",
                        (event["project_id"],event["operation_key"],display,payload["description"],payload["host_scope"],
                         payload["working_directory"],payload["risk"],"Declared command contract; not authorized automatically.",
                         event["source_ref"],stamp,payload["owner"],CONTRACT_VERSION,payload["entrypoint"],canonical_json(payload["argv"]),
                         canonical_json(payload["input_schema"]),canonical_json(payload["prerequisites"]),payload["timeout_seconds"],
                         payload["idempotency"],payload["state"],provenance,payload["source_digest"]),
                    )
                    operation_id = int(cur.lastrowid)
                    revision_action = "create"
                if "display_title" in payload:
                    conn.execute("update project_operations set display_title=? where operation_id=?",
                                 (payload["display_title"], operation_id))
                conn.execute(
                    """insert into command_catalog_events(event_id,project_id,operation_key,action,contract_version,payload_json,
                       payload_sha256,source_ref,source_commit,occurred_at,ingested_at,status,operation_id,error)
                       values(?,?,?,?,?,?,?,?,?,?,?,'applied',?,null)""",
                    (event["event_id"],event["project_id"],event["operation_key"],event["action"],CONTRACT_VERSION,
                     canonical_json(payload),event["payload_sha256"],event["source_ref"],event["source_commit"],event["occurred_at"],stamp,operation_id),
                )
                conn.execute(
                    """insert into command_catalog_revisions(operation_id,event_id,action,payload_sha256,payload_json,recorded_at)
                       values(?,?,?,?,?,?)""",
                    (operation_id,event["event_id"],revision_action,event["payload_sha256"],canonical_json(payload),stamp),
                )
                readback = conn.execute("select operation_id,source_digest,enabled_status from project_operations where operation_id=?", (operation_id,)).fetchone()
                if readback != (operation_id,payload["source_digest"],payload["state"]):
                    raise RuntimeError("command_readback_failed")
                applied += 1
                receipts.append({"event_id": event["event_id"], "status": "applied", "operation_id": operation_id, "sigla": f"CMD{operation_id}"})
            if conn.execute("pragma foreign_key_check").fetchall():
                raise RuntimeError("foreign_key_check_failed")
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()
    return {"status": "PASS", "applied": applied, "duplicate": duplicate, "receipts": receipts}


def reconcile_manifest(db_path: Path, manifest_path: Path) -> dict[str, Any]:
    manifest = load_manifest(manifest_path)
    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    try:
        rows = {row[0]: row[1:] for row in conn.execute("select operation,source_digest,enabled_status,operation_id from project_operations where project_id=?", (manifest["project_id"],))}
    finally:
        conn.close()
    commands = []
    for command in manifest["commands"]:
        current = rows.get(command["key"])
        state = "PASS" if current and current[0] == command["source_digest"] and current[1] == command["state"] else "PARTIAL"
        commands.append({"key": command["key"], "status": state, "operation_id": current[2] if current else None, "reason": None if state == "PASS" else "unreconciled_or_drift"})
    return {"status": "PASS" if all(x["status"] == "PASS" for x in commands) else "PARTIAL", "project_id": manifest["project_id"], "commands": commands}


def coverage_report(db_path: Path) -> dict[str, Any]:
    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    projects = conn.execute("select project_id,slug,archived from projects order by project_id").fetchall()
    repos = conn.execute("select project_id,worktree_path,status from repositories where worktree_path is not null order by canonical desc,repository_id").fetchall()
    conn.close()
    by_project: dict[int,list[sqlite3.Row]] = {}
    for row in repos:
        by_project.setdefault(int(row["project_id"]), []).append(row)
    results=[]
    for project in projects:
        candidates=by_project.get(int(project["project_id"]),[])
        observable=[]
        for row in candidates:
            root=Path(str(row["worktree_path"])).expanduser()
            if root.is_dir(): observable.append(root)
        manifests=[root/MANIFEST_RELATIVE for root in observable if (root/MANIFEST_RELATIVE).is_file()]
        if manifests:
            try:
                reports=[reconcile_manifest(db_path,path) for path in manifests]
                status="PASS" if any(x["status"]=="PASS" for x in reports) else "PARTIAL"
                reason="manifest_reconciled" if status=="PASS" else "manifest_unreconciled_or_drift"
            except ValueError as exc:
                status,reason="BLOCKED",str(exc)
        elif observable:
            status,reason="PARTIAL","observable_without_manifest_bootstrap_only"
        else:
            status,reason="BLOCKED","offline_remote_or_no_observable_repository"
        results.append({"project_id":project["project_id"],"slug":project["slug"],"archived":bool(project["archived"]),"status":status,"reason":reason})
    counts={state:sum(x["status"]==state for x in results) for state in ("PASS","PARTIAL","BLOCKED")}
    return {"status":"PASS","counts":counts,"projects":results,"limits":["Only registered locally observable repository paths were inspected.","Offline or remote projects are BLOCKED for automation coverage, not declared absent.","PARTIAL projects retain bootstrap catalog entries but have no reconciled owner manifest."]}


def dispatch(argv: list[str], *, db_path: Path) -> int | None:
    if not argv or argv[0] != "command-catalog":
        return None
    parser=argparse.ArgumentParser(prog="megavault.py command-catalog")
    sub=parser.add_subparsers(dest="action",required=True)
    validate=sub.add_parser("validate"); validate.add_argument("--manifest",type=Path,required=True)
    emit=sub.add_parser("emit"); emit.add_argument("--manifest",type=Path,required=True); emit.add_argument("--outbox",type=Path,required=True); emit.add_argument("--source-commit")
    ingest=sub.add_parser("ingest"); ingest.add_argument("--event",type=Path,action="append",default=[]); ingest.add_argument("--outbox",type=Path)
    reconcile=sub.add_parser("reconcile"); reconcile.add_argument("--manifest",type=Path,required=True)
    titles=sub.add_parser("titles"); titles.add_argument("--apply", action="store_true")
    coverage=sub.add_parser("coverage"); coverage.add_argument("--output",type=Path)
    args=parser.parse_args(argv[1:])
    if args.action=="titles":
        from .command_titles import migrate_titles, title_coverage
        result = migrate_titles(db_path) if args.apply else title_coverage(db_path)
        print(json.dumps(result, ensure_ascii=False, sort_keys=True))
        return 0 if result["status"] == "PASS" else 2
    if args.action=="validate":
        manifest=load_manifest(args.manifest); print(json.dumps({"status":"PASS","project_id":manifest["project_id"],"commands":len(manifest["commands"]),"contract_version":CONTRACT_VERSION},sort_keys=True)); return 0
    if args.action=="emit":
        print(json.dumps(emit_manifest(args.manifest,args.outbox,args.source_commit),sort_keys=True)); return 0
    if args.action=="ingest":
        paths=list(args.event)
        if args.outbox:
            paths.extend(sorted(args.outbox.glob("CE-*.json")))
        if not paths: raise ValueError("no_events")
        print(json.dumps(ingest_events(db_path,paths),sort_keys=True)); return 0
    if args.action=="reconcile":
        result=reconcile_manifest(db_path,args.manifest); print(json.dumps(result,sort_keys=True)); return 0 if result["status"]=="PASS" else 2
    result=coverage_report(db_path)
    payload=json.dumps(result,ensure_ascii=False,indent=2,sort_keys=True)+"\n"
    if args.output:
        args.output.write_text(payload,encoding="utf-8")
        os.chmod(args.output,0o600)
        print(json.dumps({"status":"PASS","counts":result["counts"],"output":str(args.output)},sort_keys=True))
    else: print(payload,end="")
    return 0
