#!/usr/bin/env python3
"""Controlled execution receipts for catalogued MegaVault commands.

The command archive remains owned by Fedora System Monitor.  This module stores
only immutable request/state metadata and an optional archive execution ID.
"""
from __future__ import annotations

import argparse
import fcntl
import getpass
import hashlib
import json
import os
import re
import shutil
import signal
import sqlite3
import subprocess
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import installation
from .runtime_db import CANONICAL_LOCK, is_canonical_database


REFERENCE = re.compile(r"^CMD([1-9][0-9]*)$")
CR_REFERENCE = re.compile(r"^CR([1-9][0-9]*)$")
SAFE_IDENTITY = re.compile(r"^[A-Za-z0-9._:@/+-]{1,200}$")
REQUEST_KEY = re.compile(r"^[A-Za-z0-9._:-]{8,200}$")
SECRET_NAME = re.compile(r"(?:password|passwd|secret|token|credential|private[_-]?key|api[_-]?key)", re.I)
PLACEHOLDER = re.compile(r"^\{([A-Za-z][A-Za-z0-9_]*)\}$")
FORBIDDEN_EXECUTABLES = {"sudo", "doas", "pkexec", "su"}
FINAL_STATES = {"PASS", "FAIL", "BLOCKED"}
SAFE_ENV = (
    "PATH", "HOME", "USER", "LOGNAME", "LANG", "LC_ALL", "XDG_RUNTIME_DIR",
    "DBUS_SESSION_BUS_ADDRESS",
)


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def canonical_json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def digest(value: Any) -> str:
    return hashlib.sha256(canonical_json(value).encode("utf-8")).hexdigest()


def _lock_path(db_path: Path) -> Path:
    return CANONICAL_LOCK if is_canonical_database(db_path) else db_path.with_suffix(db_path.suffix + ".command-run.lock")


def _connect(db_path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    conn.execute("pragma foreign_keys=on")
    return conn


def ensure_schema(conn: sqlite3.Connection) -> bool:
    before = {
        (str(row[0]), str(row[1]))
        for row in conn.execute("select type,name from sqlite_master where type in ('table','index','trigger')")
    }
    statements = (
        """CREATE TABLE IF NOT EXISTS command_authorization_events(
          authorization_id INTEGER PRIMARY KEY AUTOINCREMENT,
          operation_id INTEGER NOT NULL REFERENCES project_operations(operation_id) ON UPDATE CASCADE ON DELETE RESTRICT,
          command_digest TEXT NOT NULL CHECK(length(command_digest)=64),
          allowed INTEGER NOT NULL CHECK(allowed IN (0,1)),
          actor TEXT NOT NULL,
          request_key TEXT NOT NULL UNIQUE,
          authorized_at TEXT NOT NULL
        )""",
        """CREATE INDEX IF NOT EXISTS idx_command_authorization_current
          ON command_authorization_events(operation_id,authorization_id DESC)""",
        """CREATE TABLE IF NOT EXISTS command_runs(
          run_id INTEGER PRIMARY KEY AUTOINCREMENT,
          cr_number INTEGER NOT NULL UNIQUE CHECK(cr_number > 0),
          cr_ref TEXT NOT NULL UNIQUE CHECK(cr_ref='CR'||CAST(cr_number AS TEXT)),
          operation_id INTEGER NOT NULL REFERENCES project_operations(operation_id) ON UPDATE CASCADE ON DELETE RESTRICT,
          project_id INTEGER NOT NULL REFERENCES projects(project_id) ON UPDATE CASCADE ON DELETE RESTRICT,
          host_id TEXT NOT NULL REFERENCES hosts(host_id) ON UPDATE CASCADE ON DELETE RESTRICT,
          actor TEXT NOT NULL,
          request_key TEXT NOT NULL UNIQUE,
          request_fingerprint TEXT NOT NULL CHECK(length(request_fingerprint)=64),
          command_digest TEXT NOT NULL CHECK(length(command_digest)=64),
          parameters_json TEXT NOT NULL,
          target_key TEXT NOT NULL,
          status TEXT NOT NULL CHECK(status IN ('RUNNING','PASS','FAIL','BLOCKED')),
          requested_at TEXT NOT NULL,
          started_at TEXT,
          ended_at TEXT,
          exit_code INTEGER,
          reason TEXT,
          coverage TEXT NOT NULL,
          evidence_uri TEXT NOT NULL,
          archive_execution_id TEXT,
          process_pid INTEGER,
          process_start_token TEXT,
          boot_id TEXT,
          CHECK((status='RUNNING' AND ended_at IS NULL) OR (status<>'RUNNING' AND ended_at IS NOT NULL))
        )""",
        """CREATE UNIQUE INDEX IF NOT EXISTS idx_command_runs_active_target
          ON command_runs(target_key) WHERE status='RUNNING'""",
        """CREATE INDEX IF NOT EXISTS idx_command_runs_command_time
          ON command_runs(operation_id,requested_at)""",
        """CREATE TABLE IF NOT EXISTS command_run_events(
          event_id INTEGER PRIMARY KEY AUTOINCREMENT,
          run_id INTEGER NOT NULL REFERENCES command_runs(run_id) ON UPDATE CASCADE ON DELETE RESTRICT,
          status TEXT NOT NULL CHECK(status IN ('RUNNING','PASS','FAIL','BLOCKED')),
          occurred_at TEXT NOT NULL,
          reason TEXT,
          exit_code INTEGER,
          coverage TEXT NOT NULL,
          evidence_uri TEXT NOT NULL,
          archive_execution_id TEXT
        )""",
        """CREATE INDEX IF NOT EXISTS idx_command_run_events_run
          ON command_run_events(run_id,event_id)""",
        """CREATE TRIGGER IF NOT EXISTS command_authorizations_no_update
          BEFORE UPDATE ON command_authorization_events BEGIN
          SELECT RAISE(ABORT,'command authorizations are immutable'); END""",
        """CREATE TRIGGER IF NOT EXISTS command_authorizations_no_delete
          BEFORE DELETE ON command_authorization_events BEGIN
          SELECT RAISE(ABORT,'command authorizations are immutable'); END""",
        """CREATE TRIGGER IF NOT EXISTS command_runs_no_delete
          BEFORE DELETE ON command_runs BEGIN
          SELECT RAISE(ABORT,'command receipts are immutable'); END""",
        """CREATE TRIGGER IF NOT EXISTS command_runs_identity_immutable
          BEFORE UPDATE OF cr_number,cr_ref,operation_id,project_id,host_id,actor,request_key,
                           request_fingerprint,command_digest,parameters_json,target_key,requested_at
          ON command_runs BEGIN
          SELECT RAISE(ABORT,'command receipt identity is immutable'); END""",
        """CREATE TRIGGER IF NOT EXISTS command_runs_final_immutable
          BEFORE UPDATE ON command_runs WHEN OLD.status IN ('PASS','FAIL','BLOCKED') BEGIN
          SELECT RAISE(ABORT,'final command receipt is immutable'); END""",
        """CREATE TRIGGER IF NOT EXISTS command_run_events_no_update
          BEFORE UPDATE ON command_run_events BEGIN
          SELECT RAISE(ABORT,'command run history is immutable'); END""",
        """CREATE TRIGGER IF NOT EXISTS command_run_events_no_delete
          BEFORE DELETE ON command_run_events BEGIN
          SELECT RAISE(ABORT,'command run history is immutable'); END""",
    )
    for statement in statements:
        conn.execute(statement)
    after = {
        (str(row[0]), str(row[1]))
        for row in conn.execute("select type,name from sqlite_master where type in ('table','index','trigger')")
    }
    return after != before


def _operation_id(value: str) -> int:
    match = REFERENCE.fullmatch(value)
    if not match:
        raise ValueError("command_reference_invalid")
    return int(match.group(1))


def _cr_number(value: str) -> int:
    match = CR_REFERENCE.fullmatch(value)
    if not match:
        raise ValueError("command_receipt_reference_invalid")
    return int(match.group(1))


def _parse_inputs(values: list[str]) -> dict[str, Any]:
    parsed: dict[str, Any] = {}
    for value in values:
        if "=" not in value:
            raise ValueError("input_must_be_name_equals_json")
        name, raw = value.split("=", 1)
        if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]*", name) or name in parsed:
            raise ValueError("input_name_invalid_or_duplicate")
        if SECRET_NAME.search(name):
            raise ValueError("secret_inputs_forbidden_use_runtime_provider")
        try:
            parsed[name] = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise ValueError("input_value_must_be_json") from exc
    return parsed


def _validate_inputs(schema: dict[str, Any], values: dict[str, Any], cwd: Path) -> dict[str, Any]:
    properties = schema.get("properties", {})
    required = set(schema.get("required", []))
    if set(values) - set(properties):
        raise ValueError("input_unknown")
    if required - set(values):
        raise ValueError("input_required_missing")
    result: dict[str, Any] = {}
    for name, value in values.items():
        spec = properties[name]
        kind = spec["type"]
        valid = (
            (kind == "string" and isinstance(value, str)) or
            (kind == "integer" and isinstance(value, int) and not isinstance(value, bool)) or
            (kind == "number" and isinstance(value, (int, float)) and not isinstance(value, bool)) or
            (kind == "boolean" and isinstance(value, bool)) or
            (kind == "enum" and value in spec.get("enum", [])) or
            (kind == "path" and isinstance(value, str))
        )
        if not valid:
            raise ValueError(f"input_type_invalid:{name}")
        if kind in {"integer", "number"}:
            if "minimum" in spec and value < spec["minimum"]:
                raise ValueError(f"input_below_minimum:{name}")
            if "maximum" in spec and value > spec["maximum"]:
                raise ValueError(f"input_above_maximum:{name}")
        if isinstance(value, str):
            if "\x00" in value or "\n" in value or "\r" in value:
                raise ValueError(f"input_control_character:{name}")
            if "pattern" in spec and re.fullmatch(spec["pattern"], value) is None:
                raise ValueError(f"input_pattern_mismatch:{name}")
        if kind == "path":
            candidate = Path(value)
            if value.startswith("~") or ".." in candidate.parts:
                raise ValueError(f"input_path_invalid:{name}")
            resolved = (candidate if candidate.is_absolute() else cwd / candidate).resolve(strict=False)
            try:
                resolved.relative_to(cwd)
            except ValueError as exc:
                raise ValueError(f"input_path_outside_workdir:{name}") from exc
            value = str(resolved)
        result[name] = value
    return result


def _render_argv(entrypoint: str, declared: list[str], values: dict[str, Any]) -> list[str]:
    result = [entrypoint]
    used: set[str] = set()
    for token in declared:
        match = PLACEHOLDER.fullmatch(token)
        if not match:
            if "{" in token or "}" in token:
                raise ValueError("argv_placeholder_must_be_whole_token")
            result.append(token)
            continue
        name = match.group(1)
        if name not in values:
            raise ValueError(f"argv_input_missing:{name}")
        used.add(name)
        value = values[name]
        if isinstance(value, bool):
            result.append("true" if value else "false")
        else:
            result.append(str(value))
    if set(values) - used:
        raise ValueError("input_not_bound_to_argv")
    if Path(result[0]).name in FORBIDDEN_EXECUTABLES or any(Path(x).name in FORBIDDEN_EXECUTABLES for x in result[1:]):
        raise ValueError("generic_privilege_escalation_forbidden")
    return result


def _load_command(conn: sqlite3.Connection, reference: str) -> sqlite3.Row:
    operation_id = _operation_id(reference)
    row = conn.execute(
        """select po.*,p.slug project_slug from project_operations po
             join projects p on p.project_id=po.project_id where po.operation_id=?""",
        (operation_id,),
    ).fetchone()
    if row is None:
        raise KeyError(reference)
    if row["contract_version"] != "megavault.command/v1" or not row["source_digest"]:
        raise ValueError("command_has_no_executable_contract")
    return row


def _resolve_cwd(conn: sqlite3.Connection, command: sqlite3.Row) -> Path:
    repo = conn.execute(
        """select worktree_path from repositories where project_id=? and canonical=1
             and status='active' and worktree_path is not null order by repository_id limit 1""",
        (command["project_id"],),
    ).fetchone()
    if not repo:
        raise ValueError("canonical_project_worktree_unavailable")
    root = Path(str(repo[0])).expanduser().resolve(strict=True)
    declared = Path(str(command["workdir"] or ".")).expanduser()
    cwd = (declared if declared.is_absolute() else root / declared).resolve(strict=True)
    if not cwd.is_dir():
        raise ValueError("working_directory_unavailable")
    try:
        cwd.relative_to(root)
    except ValueError as exc:
        raise ValueError("working_directory_outside_project") from exc
    return cwd


def _runtime_os_id() -> str:
    try:
        return next(
            line.split("=", 1)[1].strip().strip('"') for line in Path("/etc/os-release").read_text().splitlines()
            if line.startswith("ID=")
        )
    except (OSError, StopIteration) as exc:
        raise ValueError("runtime_host_unverifiable") from exc


def _resolve_host(conn: sqlite3.Connection, command: sqlite3.Row, requested: str | None) -> sqlite3.Row:
    name = requested or str(command["host"] or "")
    row = conn.execute("select * from hosts where name=? or host_id=?", (name, name)).fetchone()
    if row is None:
        raise ValueError("target_host_not_registered")
    if str(command["host"] or "") not in {str(row["name"]), str(row["host_id"])}:
        raise ValueError("target_host_mismatch")
    if row["kind"] != "local_workstation" or str(row["os"] or "").casefold().find("fedora") < 0:
        raise ValueError("target_host_not_local_fedora")
    if _runtime_os_id() != "fedora":
        raise ValueError("runtime_host_mismatch")
    return row


def _authorization_current(conn: sqlite3.Connection, command: sqlite3.Row) -> bool:
    row = conn.execute(
        """select allowed,command_digest from command_authorization_events
             where operation_id=? order by authorization_id desc limit 1""",
        (command["operation_id"],),
    ).fetchone()
    return bool(
        command["enabled_status"] == "enabled" and command["execution_allowed"] == 1 and
        row and row["allowed"] == 1 and row["command_digest"] == command["source_digest"]
    )


def authorize(db_path: Path, reference: str, *, actor: str, request_key: str, allow: bool, confirm: str) -> dict[str, Any]:
    if not SAFE_IDENTITY.fullmatch(actor) or not REQUEST_KEY.fullmatch(request_key):
        raise ValueError("authorization_identity_invalid")
    if confirm != reference:
        raise ValueError("authorization_confirmation_required")
    lock_path = _lock_path(db_path)
    lock_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    with lock_path.open("a+", encoding="utf-8") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        conn = _connect(db_path)
        try:
            conn.execute("begin immediate")
            ensure_schema(conn)
            command = _load_command(conn, reference)
            existing = conn.execute(
                "select operation_id,command_digest,allowed,actor,authorized_at from command_authorization_events where request_key=?",
                (request_key,),
            ).fetchone()
            if existing:
                expected = (command["operation_id"], command["source_digest"], int(allow), actor)
                if tuple(existing[:4]) != expected:
                    raise ValueError("authorization_request_key_collision")
                conn.commit()
                return {"status": "PASS", "duplicate": True, "command": reference, "allowed": bool(existing[2]), "authorized_at": existing[4]}
            if allow and command["enabled_status"] != "enabled":
                raise ValueError("command_manifest_not_enabled")
            stamp = utc_now()
            conn.execute(
                """insert into command_authorization_events(operation_id,command_digest,allowed,actor,request_key,authorized_at)
                   values(?,?,?,?,?,?)""",
                (command["operation_id"], command["source_digest"], int(allow), actor, request_key, stamp),
            )
            conn.execute("update project_operations set execution_allowed=? where operation_id=?", (int(allow), command["operation_id"]))
            conn.commit()
            return {"status": "PASS", "duplicate": False, "command": reference, "allowed": allow, "authorized_at": stamp}
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()


def _next_cr_number(conn: sqlite3.Connection) -> int:
    old = conn.execute("select coalesce(max(number),0) from human_id_mappings where prefix='CR'").fetchone()[0]
    new = conn.execute("select coalesce(max(cr_number),0) from command_runs").fetchone()[0]
    return max(int(old), int(new)) + 1


def _event(conn: sqlite3.Connection, run_id: int, status: str, stamp: str, *, reason: str | None,
           exit_code: int | None, coverage: str, evidence_uri: str, archive_execution_id: str | None) -> None:
    conn.execute(
        """insert into command_run_events(run_id,status,occurred_at,reason,exit_code,coverage,evidence_uri,archive_execution_id)
           values(?,?,?,?,?,?,?,?)""",
        (run_id, status, stamp, reason, exit_code, coverage, evidence_uri, archive_execution_id),
    )


def _finalize(db_path: Path, run_id: int, status: str, *, reason: str | None, exit_code: int | None,
              coverage: str, evidence_uri: str, archive_execution_id: str | None, ended_at: str | None = None) -> dict[str, Any]:
    if status not in FINAL_STATES:
        raise ValueError("final_status_invalid")
    stamp = ended_at or utc_now()
    lock_path = _lock_path(db_path)
    with lock_path.open("a+", encoding="utf-8") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        conn = _connect(db_path)
        try:
            conn.execute("begin immediate")
            row = conn.execute("select status,cr_ref from command_runs where run_id=?", (run_id,)).fetchone()
            if not row:
                raise KeyError(run_id)
            if row["status"] in FINAL_STATES:
                conn.commit()
                return receipt(conn, str(row["cr_ref"]))
            conn.execute(
                """update command_runs set status=?,ended_at=?,exit_code=?,reason=?,coverage=?,evidence_uri=?,archive_execution_id=?
                   where run_id=?""",
                (status, stamp, exit_code, reason, coverage, evidence_uri, archive_execution_id, run_id),
            )
            _event(conn, run_id, status, stamp, reason=reason, exit_code=exit_code, coverage=coverage,
                   evidence_uri=evidence_uri, archive_execution_id=archive_execution_id)
            conn.commit()
            return receipt(conn, str(row["cr_ref"]))
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()


def _process_token(pid: int) -> str | None:
    try:
        return Path(f"/proc/{pid}/stat").read_text().split()[21]
    except (OSError, IndexError):
        return None


def _archive_lookup(label: str, *, ea: str = "ea") -> dict[str, Any] | None:
    try:
        result = subprocess.run(
            [ea, "--json", "search", f'"{label}"', "--source", "launcher", "--limit", "5"],
            stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=10, check=False,
            env={key: os.environ[key] for key in SAFE_ENV if key in os.environ},
        )
        rows = json.loads(result.stdout) if result.returncode == 0 else []
    except (OSError, subprocess.SubprocessError, json.JSONDecodeError):
        return None
    for row in rows if isinstance(rows, list) else []:
        if row.get("source") == "launcher":
            return row
    return None


def _blocked_allocation(db_path: Path, command: sqlite3.Row, host_id: str, actor: str, request_key: str,
                        fingerprint: str, parameters: dict[str, Any], target_key: str, reason: str) -> dict[str, Any]:
    return _allocate(db_path, command, host_id, actor, request_key, fingerprint, parameters, target_key, blocked_reason=reason)[0]


def _allocate(db_path: Path, command: sqlite3.Row, host_id: str, actor: str, request_key: str,
              fingerprint: str, parameters: dict[str, Any], target_key: str,
              blocked_reason: str | None = None) -> tuple[dict[str, Any], int | None]:
    lock_path = _lock_path(db_path)
    lock_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    with lock_path.open("a+", encoding="utf-8") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        conn = _connect(db_path)
        try:
            conn.execute("begin immediate")
            ensure_schema(conn)
            existing = conn.execute("select cr_ref,request_fingerprint from command_runs where request_key=?", (request_key,)).fetchone()
            if existing:
                if existing["request_fingerprint"] != fingerprint:
                    raise ValueError("request_key_collision")
                conn.commit()
                result = receipt(conn, str(existing["cr_ref"]))
                result["duplicate"] = True
                return result, None
            cr_number = _next_cr_number(conn)
            cr_ref = f"CR{cr_number}"
            stamp = utc_now()
            active = conn.execute("select cr_ref from command_runs where target_key=? and status='RUNNING'", (target_key,)).fetchone()
            reason = blocked_reason or (f"target_busy:{active['cr_ref']}" if active else None)
            status = "BLOCKED" if reason else "RUNNING"
            ended = stamp if status == "BLOCKED" else None
            cur = conn.execute(
                """insert into command_runs(cr_number,cr_ref,operation_id,project_id,host_id,actor,request_key,
                   request_fingerprint,command_digest,parameters_json,target_key,status,requested_at,started_at,ended_at,
                   exit_code,reason,coverage,evidence_uri,archive_execution_id,process_pid,process_start_token,boot_id)
                   values(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (cr_number, cr_ref, command["operation_id"], command["project_id"], host_id, actor, request_key,
                 fingerprint, command["source_digest"], canonical_json(parameters), target_key, status, stamp,
                 stamp if status == "RUNNING" else None, ended, None, reason, "pending" if status == "RUNNING" else "not-started",
                 "pending://archive" if status == "RUNNING" else "native://not-started", None, None, None,
                 Path("/proc/sys/kernel/random/boot_id").read_text().strip()),
            )
            run_id = int(cur.lastrowid)
            _event(conn, run_id, status, stamp, reason=reason, exit_code=None,
                   coverage="pending" if status == "RUNNING" else "not-started",
                   evidence_uri="pending://archive" if status == "RUNNING" else "native://not-started",
                   archive_execution_id=None)
            conn.commit()
            return receipt(conn, cr_ref), run_id if status == "RUNNING" else None
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()


def _dryer_status_query(command: sqlite3.Row, argv: list[str]) -> bool:
    """Only the fixed read-only dryer query may contribute a sensor state."""
    rule = installation.command_route('status')
    return bool(
        rule and command["project_slug"] == rule["project"] and command["operation"] == rule["operation"]
        and command["idempotency"] == "read_only" and len(argv) == 6
        and argv[:5] == ["/usr/bin/env", rule["environment_flag"], rule["helper"], "status", "--timeout"]
        and argv[5].isascii() and argv[5].isdecimal()
    )


def _dryer_observation(line: bytes) -> tuple[str, str]:
    # The installed status helper prints one line only after two fresh, advancing
    # heartbeats. Keep a fixed enum in the immutable receipt, never its raw output.
    match = re.fullmatch(
        rb"(IDLE|RUNNING): campioni nuovi ricevuti via SSH \(RMS [0-9]{1,8}\.[0-9]{3}\)\."
        rb" Fedora e relay Oracle attivi\.\n?", line,
    )
    if not match:
        return "FAIL", "dryer_unavailable"
    return "PASS", "dryer_idle" if match[1] == b"IDLE" else "dryer_running"


def run_command(db_path: Path, reference: str, *, inputs: list[str], actor: str, request_key: str,
                host: str | None = None, confirm_risk: str | None = None, dry_run: bool = False,
                ea: str = "ea", background: bool = False) -> dict[str, Any]:
    if not SAFE_IDENTITY.fullmatch(actor) or not REQUEST_KEY.fullmatch(request_key):
        raise ValueError("run_identity_invalid")
    values = _parse_inputs(inputs)
    conn = _connect(db_path)
    try:
        command = _load_command(conn, reference)
        cwd = _resolve_cwd(conn, command)
        schema = json.loads(command["input_schema_json"])
        parameters = _validate_inputs(schema, values, cwd)
        declared = json.loads(command["argv_json"])
        argv = _render_argv(str(command["entrypoint"]), declared, parameters)
        target_name = host or str(command["host"] or "")
        fingerprint = digest({"command": reference, "digest": command["source_digest"], "actor": actor,
                              "host": target_name, "parameters": parameters, "dry_run": dry_run,
                              "confirm_risk": confirm_risk})
        try:
            host_row = _resolve_host(conn, command, host)
            host_id = str(host_row["host_id"])
            block_reason = None
        except ValueError as exc:
            fallback = conn.execute("select host_id from hosts where name='fedora' order by host_id limit 1").fetchone()
            if not fallback:
                raise
            host_id = str(fallback[0])
            block_reason = str(exc)
        target_key = f"{command['project_id']}:{command['operation_id']}:{host_id}"
        if block_reason:
            return _blocked_allocation(db_path, command, host_id, actor, request_key, fingerprint, parameters, target_key, block_reason)
        if not _authorization_current(conn, command):
            return _blocked_allocation(db_path, command, host_id, actor, request_key, fingerprint, parameters, target_key, "command_not_authorized")
        risky = command["risk_level"] == "high" or command["idempotency"] == "non_idempotent"
        if risky and confirm_risk != reference:
            return _blocked_allocation(db_path, command, host_id, actor, request_key, fingerprint, parameters, target_key, "explicit_risk_confirmation_required")
        if dry_run:
            return _blocked_allocation(db_path, command, host_id, actor, request_key, fingerprint, parameters, target_key, "dry_run_validated_not_executed")
    finally:
        conn.close()

    allocated, run_id = _allocate(db_path, command, host_id, actor, request_key, fingerprint, parameters, target_key)
    if run_id is None:
        return allocated
    executable = shutil.which(argv[0]) if "/" not in argv[0] else str((cwd / argv[0]).resolve(strict=False) if not Path(argv[0]).is_absolute() else Path(argv[0]))
    if not executable or not os.access(executable, os.X_OK):
        return _finalize(db_path, run_id, "BLOCKED", reason="executable_unavailable_or_not_permitted", exit_code=None,
                         coverage="not-started", evidence_uri="native://not-started", archive_execution_id=None)
    argv[0] = executable
    archive = shutil.which(ea)
    label = f"megavault-{allocated['reference']}"
    launch = [archive, "sources", "run", "--source", "launcher", "--name", label, "--", *argv] if archive else argv
    environment = {key: os.environ[key] for key in SAFE_ENV if key in os.environ}
    environment["MEGAVAULT_COMMAND_REFERENCE"] = allocated["reference"]
    dryer_query = _dryer_status_query(command, argv)
    use_background = background and installation.matches_route("mail", allocated["project"], allocated["command_key"])
    try:
        process = subprocess.Popen(
            launch, cwd=cwd, stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE if dryer_query else subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            env=environment, shell=False, close_fds=True, start_new_session=True,
        )
    except OSError:
        return _finalize(db_path, run_id, "BLOCKED", reason="process_launch_failed", exit_code=None,
                         coverage="not-started", evidence_uri="native://not-started", archive_execution_id=None)
    token = _process_token(process.pid)
    update = _connect(db_path)
    try:
        update.execute("update command_runs set process_pid=?,process_start_token=? where run_id=?", (process.pid, token, run_id))
        update.commit()
    finally:
        update.close()
    wait_args = (db_path, run_id, process, int(command["timeout_seconds"]), archive, label, ea, dryer_query)
    if use_background:
        threading.Thread(target=_wait_for_command, args=wait_args, daemon=True).start()
        return allocated
    return _wait_for_command(*wait_args)


def _wait_for_command(db_path: Path, run_id: int, process: subprocess.Popen, timeout: int,
                      archive: str | None, label: str, ea: str, dryer_query: bool) -> dict[str, Any]:
    timed_out = False
    observation = b""
    try:
        code = process.wait(timeout=timeout)
        if dryer_query and code == 0:
            # One short line fits in the pipe. Never wait for an inherited
            # descriptor or load an unbounded stream from a child.
            try:
                os.set_blocking(process.stdout.fileno(), False)
                observation = process.stdout.read(257) or b""
            except OSError:
                observation = b""
    except subprocess.TimeoutExpired:
        timed_out = True
        try:
            os.killpg(process.pid, signal.SIGTERM)
            process.wait(timeout=2)
        except (ProcessLookupError, subprocess.TimeoutExpired):
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            process.wait()
        code = None
    finally:
        if dryer_query:
            process.stdout.close()
    archive_row = _archive_lookup(label, ea=ea) if archive else None
    archive_id = str(archive_row["id"]) if archive_row and archive_row.get("id") else None
    coverage = str(archive_row.get("coverage", "metadata-only")) if archive_row else "not-covered"
    uri = f"fsm-ea://execution/{archive_id}" if archive_id else f"native://process/{process.pid}"
    if timed_out:
        return _finalize(db_path, run_id, "FAIL", reason="dryer_timeout" if dryer_query else "timeout",
                         exit_code=None, coverage=coverage, evidence_uri=uri, archive_execution_id=archive_id)
    normalized = int(code) if code is not None and code >= 0 else 128 + abs(int(code or 0))
    status, reason = ("PASS", None) if normalized == 0 else ("FAIL", "nonzero_exit")
    if dryer_query:
        status, reason = _dryer_observation(observation)
    return _finalize(db_path, run_id, status, reason=reason, exit_code=normalized,
                     coverage=coverage, evidence_uri=uri, archive_execution_id=archive_id)


def receipt(conn: sqlite3.Connection, reference: str) -> dict[str, Any]:
    number = _cr_number(reference)
    row = conn.execute(
        """select r.*,p.slug project_slug,po.operation command_key,po.display_title from command_runs r
             join projects p on p.project_id=r.project_id
             join project_operations po on po.operation_id=r.operation_id where r.cr_number=?""",
        (number,),
    ).fetchone()
    if row is None:
        legacy = conn.execute(
            """select sigla,external_key,source_inventory_id,status,created_at from human_id_mappings
                 where prefix='CR' and number=?""", (number,),
        ).fetchone()
        if legacy:
            return {"reference": legacy["sigla"], "kind": "legacy_archive_execution", "archive_execution_id": legacy["external_key"],
                    "source_inventory_id": legacy["source_inventory_id"], "status": legacy["status"], "created_at": legacy["created_at"]}
        raise KeyError(reference)
    return {
        "reference": row["cr_ref"], "kind": "command_run", "project_id": row["project_id"],
        "project": row["project_slug"], "command": f"CMD{row['operation_id']}", "command_key": row["command_key"], "display_title": row["display_title"],
        "host_id": row["host_id"], "actor": row["actor"], "request_key": row["request_key"],
        "parameters": json.loads(row["parameters_json"]), "requested_at": row["requested_at"],
        "started_at": row["started_at"], "ended_at": row["ended_at"], "status": row["status"],
        "exit_code": row["exit_code"], "reason": row["reason"], "coverage": row["coverage"],
        "evidence_uri": row["evidence_uri"], "archive_execution_id": row["archive_execution_id"],
    }


def get_receipt(db_path: Path, reference: str) -> dict[str, Any]:
    conn = _connect(db_path)
    try:
        return receipt(conn, reference)
    finally:
        conn.close()


def reconcile(db_path: Path, *, ea: str = "ea") -> dict[str, Any]:
    conn = _connect(db_path)
    rows = conn.execute("select run_id,cr_ref,process_pid,process_start_token,boot_id from command_runs where status='RUNNING'").fetchall()
    conn.close()
    finalized = active = 0
    boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    for row in rows:
        archive = _archive_lookup(f"megavault-{row['cr_ref']}", ea=ea)
        if archive and archive.get("state") != "active" and archive.get("exit_code") is not None:
            code = int(archive["exit_code"])
            _finalize(db_path, int(row["run_id"]), "PASS" if code == 0 else "FAIL",
                      reason="reconciled_after_crash" if code == 0 else "reconciled_nonzero_exit",
                      exit_code=code, coverage=str(archive.get("coverage", "metadata-only")),
                      evidence_uri=f"fsm-ea://execution/{archive['id']}", archive_execution_id=str(archive["id"]),
                      ended_at=datetime.fromtimestamp(float(archive["ended"]), timezone.utc).isoformat().replace("+00:00", "Z"))
            finalized += 1
        elif row["boot_id"] == boot and row["process_pid"] and _process_token(int(row["process_pid"])) == row["process_start_token"]:
            active += 1
        else:
            _finalize(db_path, int(row["run_id"]), "BLOCKED", reason="interrupted_before_finalization",
                      exit_code=None, coverage="unknown", evidence_uri="native://interrupted",
                      archive_execution_id=None)
            finalized += 1
    return {"status": "PASS", "examined": len(rows), "finalized": finalized, "active": active}


def dispatch(argv: list[str], *, db_path: Path) -> int | None:
    if not argv or argv[0] not in {"command", "ref"}:
        return None
    if argv[0] == "ref":
        parser = argparse.ArgumentParser(prog="megavault.py ref")
        parser.add_argument("reference")
        args = parser.parse_args(argv[1:])
        try:
            print(json.dumps(get_receipt(db_path, args.reference), ensure_ascii=False, sort_keys=True))
            return 0
        except (ValueError, KeyError):
            print(json.dumps({"status": "NOT_FOUND", "reference": args.reference}, sort_keys=True))
            return 1
    parser = argparse.ArgumentParser(prog="megavault.py command")
    sub = parser.add_subparsers(dest="action", required=True)
    run = sub.add_parser("run")
    run.add_argument("reference")
    run.add_argument("--input", action="append", default=[])
    run.add_argument("--actor", default=f"local:{getpass.getuser()}")
    run.add_argument("--request-key", required=True)
    run.add_argument("--host")
    run.add_argument("--confirm-risk")
    run.add_argument("--dry-run", action="store_true")
    auth = sub.add_parser("authorize")
    auth.add_argument("reference")
    auth.add_argument("--actor", required=True)
    auth.add_argument("--request-key", required=True)
    auth.add_argument("--confirm", required=True)
    choice = auth.add_mutually_exclusive_group(required=True)
    choice.add_argument("--allow", action="store_true")
    choice.add_argument("--deny", action="store_true")
    sub.add_parser("reconcile")
    args = parser.parse_args(argv[1:])
    try:
        if args.action == "authorize":
            result = authorize(db_path, args.reference, actor=args.actor, request_key=args.request_key,
                               allow=args.allow, confirm=args.confirm)
        elif args.action == "reconcile":
            result = reconcile(db_path)
        else:
            result = run_command(db_path, args.reference, inputs=args.input, actor=args.actor,
                                 request_key=args.request_key, host=args.host, confirm_risk=args.confirm_risk,
                                 dry_run=args.dry_run)
    except (KeyError, ValueError) as exc:
        print(json.dumps({"status": "INVALID", "reason": str(exc)}, ensure_ascii=False, sort_keys=True))
        return 2
    print(json.dumps(result, ensure_ascii=False, sort_keys=True))
    return 0 if result.get("status") == "PASS" else 2 if result.get("status") == "BLOCKED" else 1
