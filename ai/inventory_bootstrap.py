#!/usr/bin/env python3
"""One-time, registered-scope inventory bootstrap."""

from __future__ import annotations

import argparse
import fcntl
import hashlib
import json
import os
import re
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from . import database_inventory, human_ids


BOOTSTRAP_KEY = "phase0-cross-project-v1"
LOCAL_HOST = "H0001"
LOCK_PATH = Path.home() / ".local/state/megavault/canonical-update.lock"
from . import installation
STOP_PATH = installation.input_path("review_stop", optional=True) or Path.home() / ".local/state/megavault/STOP"
BACKUP_DIR = Path.home() / ".local/state/megavault/inventory-backups"
COMMAND_DIRS = ("", "bin", "tools", "scripts")
SKIP_NAMES = {"__pycache__", ".git", ".venv", "node_modules"}
DATASSETTE_NAMES = {"metadata.json", "metadata.yml", "metadata.yaml", "datasette.yaml", "datasette.yml"}


def now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _has_column(conn: sqlite3.Connection, table: str, name: str) -> bool:
    return name in {row[1] for row in conn.execute(f"pragma table_info({table})")}


def ensure_schema(conn: sqlite3.Connection) -> bool:
    changed = human_ids.ensure_schema(conn)
    for table, column, definition in (
        ("project_operations", "source_kind", "TEXT NOT NULL DEFAULT 'manual' CHECK(source_kind IN ('manual','discovered'))"),
        ("project_operations", "source_ref", "TEXT"),
        ("project_operations", "execution_allowed", "INTEGER NOT NULL DEFAULT 0 CHECK(execution_allowed IN (0,1))"),
        ("project_operations", "last_seen", "TEXT"),
        ("services", "source_kind", "TEXT NOT NULL DEFAULT 'manual' CHECK(source_kind IN ('manual','systemd_scan'))"),
        ("services", "last_seen", "TEXT"),
    ):
        if not _has_column(conn, table, column):
            conn.execute(f"alter table {table} add column {column} {definition}")
            changed = True
    statements = (
        """CREATE UNIQUE INDEX IF NOT EXISTS idx_services_unit_identity
             ON services(coalesce(host_id,''),coalesce(scope,''),unit) WHERE unit IS NOT NULL""",
        """CREATE UNIQUE INDEX IF NOT EXISTS idx_project_operations_command_identity
             ON project_operations(project_id,command)""",
        """CREATE INDEX IF NOT EXISTS idx_project_operations_source
             ON project_operations(source_kind,project_id,last_seen)""",
        """CREATE TABLE IF NOT EXISTS inventory_bootstrap_runs (
             bootstrap_key TEXT PRIMARY KEY,
             started_at TEXT NOT NULL,
             completed_at TEXT NOT NULL,
             report_sha256 TEXT NOT NULL CHECK(length(report_sha256)=64),
             report_json TEXT NOT NULL,
             backup_path TEXT NOT NULL,
             backup_sha256 TEXT NOT NULL CHECK(length(backup_sha256)=64),
             CHECK(completed_at>=started_at)
           )""",
        """CREATE TRIGGER IF NOT EXISTS inventory_bootstrap_runs_no_update
             BEFORE UPDATE ON inventory_bootstrap_runs BEGIN
             SELECT RAISE(ABORT,'bootstrap history is immutable'); END""",
        """CREATE TRIGGER IF NOT EXISTS inventory_bootstrap_runs_no_delete
             BEFORE DELETE ON inventory_bootstrap_runs BEGIN
             SELECT RAISE(ABORT,'bootstrap history is permanent'); END""",
    )
    for statement in statements:
        existed = conn.execute(
            "select 1 from sqlite_master where name=?", (
                "idx_services_unit_identity" if "idx_services_unit_identity" in statement else
                "idx_project_operations_command_identity" if "idx_project_operations_command_identity" in statement else
                "idx_project_operations_source" if "idx_project_operations_source" in statement else
                "inventory_bootstrap_runs_no_update" if "runs_no_update" in statement else
                "inventory_bootstrap_runs_no_delete" if "runs_no_delete" in statement else
                "inventory_bootstrap_runs",
            )
        ).fetchone()
        conn.execute(statement)
        changed = changed or existed is None
    return changed


def _registered(conn: sqlite3.Connection) -> list[dict[str, object]]:
    cursor = conn.execute(
        """select r.repository_id,r.project_id,p.slug,p.archived,r.host_id,
                  r.worktree_path,r.remote_url,r.canonical
             from repositories r join projects p on p.project_id=r.project_id
            order by p.archived,r.project_id,r.canonical desc,r.repository_id"""
    )
    labels = [item[0] for item in cursor.description]
    return [dict(zip(labels, row)) for row in cursor.fetchall()]


def _repo_identity(row: dict[str, object]) -> str:
    remote = database_inventory._normalize_remote(str(row.get("remote_url") or ""))
    if remote:
        return "origin:" + remote
    path = Path(str(row.get("worktree_path") or ""))
    common = database_inventory._git(path, "rev-parse", "--path-format=absolute", "--git-common-dir") if path.is_dir() else None
    return "gitdir:" + str(Path(common).resolve()) if common else "repository:" + str(row["repository_id"])


def observable_repositories(conn: sqlite3.Connection) -> tuple[list[dict[str, object]], dict[str, int]]:
    rows = _registered(conn)
    selected: dict[str, dict[str, object]] = {}
    coverage = {"registered": len(rows), "observable": 0, "offline_or_remote": 0,
                "archived_registered": sum(int(row["archived"]) for row in rows), "deduplicated": 0}
    for row in rows:
        path = Path(str(row.get("worktree_path") or ""))
        local = row.get("host_id") in (None, LOCAL_HOST) and path.is_dir()
        if not local:
            coverage["offline_or_remote"] += 1
            continue
        identity = _repo_identity(row)
        previous = selected.get(identity)
        if previous is None or (int(row["canonical"] or 0), str(path)) > (
            int(previous["canonical"] or 0), str(previous["worktree_path"])
        ):
            selected[identity] = row
        else:
            coverage["deduplicated"] += 1
    coverage["observable"] = len(selected)
    coverage["deduplicated"] += max(0, sum(
        1 for row in rows if row.get("host_id") in (None, LOCAL_HOST)
        and Path(str(row.get("worktree_path") or "")).is_dir()
    ) - len(selected) - coverage["deduplicated"])
    return sorted(selected.values(), key=lambda row: (int(row["project_id"]), str(row["repository_id"]))), coverage


def _script_command(path: Path) -> str | None:
    if not path.is_file() or path.name.startswith("."):
        return None
    try:
        with path.open("rb") as stream:
            header = stream.read(128)
    except OSError:
        return None
    executable = os.access(path, os.X_OK)
    if header.startswith(b"#!"):
        first = header.splitlines()[0].decode("utf-8", "replace").lower()
        if "python" in first:
            return f"python3 {path}"
        if "bash" in first or "sh" in first:
            return f"bash {path}"
        return str(path)
    if executable and path.suffix == ".py":
        return f"python3 {path}"
    if executable and path.suffix == ".sh":
        return f"bash {path}"
    return str(path) if executable else None


def discover_commands(repositories: list[dict[str, object]]) -> list[dict[str, object]]:
    found: dict[tuple[int, str], dict[str, object]] = {}
    for repo in repositories:
        root = Path(str(repo["worktree_path"]))
        for relative in COMMAND_DIRS:
            directory = root / relative
            if not directory.is_dir():
                continue
            try:
                children = sorted(directory.iterdir(), key=lambda path: path.name)
            except OSError:
                continue
            for path in children:
                if path.is_dir() or path.name in SKIP_NAMES:
                    continue
                command = _script_command(path)
                if not command:
                    continue
                source_ref = str(path.relative_to(root))
                key = (int(repo["project_id"]), command)
                found[key] = {
                    "project_id": int(repo["project_id"]), "project_archived": bool(repo["archived"]),
                    "command": command, "source_ref": source_ref, "workdir": str(root),
                    "operation": "discovered_" + re.sub(r"[^a-z0-9]+", "_", source_ref.lower()).strip("_")[:120],
                }
    return sorted(found.values(), key=lambda row: (int(row["project_id"]), str(row["command"])))


def _unit_paths() -> list[tuple[str, Path]]:
    roots = (("system", Path("/etc/systemd/system")),
             ("user", Path.home() / ".config/systemd/user"),
             ("system", Path("/usr/local/lib/systemd/system")))
    result: list[tuple[str, Path]] = []
    for scope, root in roots:
        if not root.is_dir():
            continue
        for path in sorted(root.glob("*.service")):
            if path.is_file():
                result.append((scope, path))
    return result


def discover_services(repositories: list[dict[str, object]]) -> list[dict[str, object]]:
    roots = sorted(
        ((str(row["worktree_path"]), int(row["project_id"])) for row in repositories),
        key=lambda item: len(item[0]), reverse=True,
    )
    found: dict[tuple[str, str], dict[str, object]] = {}
    for scope, path in _unit_paths():
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        exec_lines = re.findall(r"^ExecStart=(.+)$", text, re.MULTILINE)
        payload = "\n".join(exec_lines)
        project_id = next((project for root, project in roots if root and root in payload), None)
        found[(scope, path.name)] = {
            "scope": scope, "unit": path.name, "name": path.name,
            "project_id": project_id, "runtime_path": exec_lines[0] if exec_lines else None,
            "source_ref": str(path),
        }
    return sorted(found.values(), key=lambda row: (str(row["scope"]), str(row["unit"])))


def discover_datasette(repositories: list[dict[str, object]]) -> list[dict[str, object]]:
    found: list[dict[str, object]] = []
    for repo in repositories:
        root = Path(str(repo["worktree_path"]))
        for relative in ("", "config", "datasette"):
            directory = root / relative
            if not directory.is_dir():
                continue
            for name in sorted(DATASSETTE_NAMES):
                path = directory / name
                if path.is_file():
                    found.append({"project_id": int(repo["project_id"]), "path": str(path),
                                  "project_archived": bool(repo["archived"])})
    return found


def build_report(conn: sqlite3.Connection) -> dict[str, object]:
    repositories, coverage = observable_repositories(conn)
    commands = discover_commands(repositories)
    services = discover_services(repositories)
    datasette = discover_datasette(repositories)
    existing_commands = {(row[0], row[1]) for row in conn.execute(
        "select project_id,command from project_operations"
    )}
    existing_services = {row[0] for row in conn.execute(
        "select unit from services where unit is not null"
    )}
    existing_databases = {(row[0] or "", row[1]) for row in conn.execute(
        "select host_id,source_path from database_inventory"
    )}
    sqlite_paths: set[str] = set()
    for repo in repositories:
        sqlite_paths.update(str(path) for path in database_inventory.discover_sqlite_files(Path(str(repo["worktree_path"]))))
    report = {
        "bootstrap_key": BOOTSTRAP_KEY,
        "mode": "read_only_diff",
        "coverage": coverage,
        "projects": {
            "total": conn.execute("select count(*) from projects").fetchone()[0],
            "archived": conn.execute("select count(*) from projects where archived=1").fetchone()[0],
        },
        "commands": {"observed": len(commands), "new": sum(
            (int(row["project_id"]), str(row["command"])) not in existing_commands for row in commands
        ), "archived_observed": sum(bool(row["project_archived"]) for row in commands)},
        "services": {
            "observed": len(services),
            "new": len({str(row["unit"]) for row in services} - existing_services),
            "aliases_deduplicated": len(services) - len({str(row["unit"]) for row in services}),
            "unmapped_project": sum(row["project_id"] is None for row in services),
        },
        "databases": {"observed_by_signature": len(sqlite_paths), "new": sum(
            (LOCAL_HOST, path) not in existing_databases for path in sqlite_paths
        ), "declared_preserved": conn.execute(
            "select count(*) from database_inventory where declared=1"
        ).fetchone()[0]},
        "datasette": {"configs_observed": len(datasette)},
        "limits": [
            "Only registered, locally observable repository paths were scanned.",
            "Remote or offline repositories and hosts were not inspected and were not marked missing.",
            "Entrypoints were parsed as definitions only and were not executed.",
            "Custom systemd coverage is limited to /etc/systemd/system, ~/.config/systemd/user, and /usr/local/lib/systemd/system.",
        ],
        "proposed": {"commands": commands, "services": services, "datasette_configs": datasette},
    }
    return report


def _report_digest(report: dict[str, object]) -> str:
    raw = json.dumps(report, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(raw).hexdigest()


def report_command(db_path: Path, output: Path | None) -> int:
    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    try:
        report = build_report(conn)
    finally:
        conn.close()
    payload = json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    if output:
        output.write_text(payload, encoding="utf-8")
    summary = {key: report[key] for key in ("bootstrap_key", "mode", "coverage", "projects", "commands", "services", "databases", "datasette", "limits")}
    if output:
        summary["output"] = str(output)
    print(json.dumps(summary, ensure_ascii=False, sort_keys=True))
    return 0


def _verified_backup(db_path: Path) -> tuple[Path, str]:
    BACKUP_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    backup = BACKUP_DIR / f"pre-{BOOTSTRAP_KEY}-{stamp}.sqlite"
    fd = os.open(backup, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    os.close(fd)
    source = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    target = sqlite3.connect(backup)
    try:
        source.backup(target)
        if target.execute("pragma integrity_check").fetchone()[0] != "ok":
            raise RuntimeError("backup integrity_check failed")
        if target.execute("pragma foreign_key_check").fetchall():
            raise RuntimeError("backup foreign_key_check failed")
    finally:
        source.close()
        target.close()
    digest = hashlib.sha256(backup.read_bytes()).hexdigest()
    return backup, digest


def _apply_commands(conn: sqlite3.Connection, rows: list[dict[str, object]], stamp: str) -> int:
    inserted = 0
    for row in rows:
        if conn.execute("select 1 from project_operations where project_id=? and command=?",
                        (row["project_id"], row["command"])).fetchone():
            continue
        operation = str(row["operation"])
        suffix = 1
        while conn.execute("select 1 from project_operations where project_id=? and operation=?",
                           (row["project_id"], operation)).fetchone():
            suffix += 1
            operation = f"{row['operation']}_{suffix}"
        conn.execute(
            """insert into project_operations(
                 project_id,operation,command,scope,host,workdir,risk_level,notes,
                 source_kind,source_ref,execution_allowed,last_seen
               ) values(?,?,?,'Catalogued definition only',?,?, 'high',?, 'discovered',?,0,?)""",
            (row["project_id"], operation, row["command"], LOCAL_HOST, row["workdir"],
             "Not authorized for execution by inventory bootstrap.", row["source_ref"], stamp),
        )
        inserted += 1
    return inserted


def _apply_services(conn: sqlite3.Connection, rows: list[dict[str, object]], stamp: str) -> int:
    inserted = 0
    for row in rows:
        existing = conn.execute(
            """select service_id from services
                 where coalesce(host_id,?)=? and unit=?
                 order by service_id limit 1""",
            (LOCAL_HOST, LOCAL_HOST, row["unit"]),
        ).fetchone()
        if existing:
            continue
        service_id = "SVC-" + hashlib.sha256(
            f"{LOCAL_HOST}\0{row['scope']}\0{row['unit']}".encode()
        ).hexdigest()[:20]
        conn.execute(
            """insert into services(
                 service_id,project_id,host_id,name,scope,unit,runtime_path,state,purpose,
                 source_ref,source_kind,last_seen
               ) values(?,?,?,?,?,?,?,'observed_definition','Custom systemd definition discovered; runtime not asserted.',?,'systemd_scan',?)""",
            (service_id, row["project_id"], LOCAL_HOST, row["name"], row["scope"], row["unit"],
             row["runtime_path"], row["source_ref"], stamp),
        )
        inserted += 1
    return inserted


def apply_command(db_path: Path) -> int:
    if STOP_PATH.exists():
        print(json.dumps({"status": "BLOCKED", "reason": "STOP present"}))
        return 2
    LOCK_PATH.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    with LOCK_PATH.open("a+", encoding="utf-8") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        conn = sqlite3.connect(db_path)
        conn.execute("pragma foreign_keys=on")
        try:
            existing = conn.execute(
                "select 1 from sqlite_master where type='table' and name='inventory_bootstrap_runs'"
            ).fetchone()
            if existing and conn.execute(
                "select 1 from inventory_bootstrap_runs where bootstrap_key=?", (BOOTSTRAP_KEY,)
            ).fetchone():
                print(json.dumps({"status": "PASS", "bootstrap": "already_applied", "bootstrap_key": BOOTSTRAP_KEY}))
                return 0
            report = build_report(conn)
            report_sha = _report_digest(report)
            if STOP_PATH.exists():
                print(json.dumps({"status": "BLOCKED", "reason": "STOP present"}))
                return 2
            backup, backup_sha = _verified_backup(db_path)
            stamp = now()
            conn.execute("begin immediate")
            ensure_schema(conn)
            repositories, _coverage = observable_repositories(conn)
            roots = [Path(str(row["worktree_path"])) for row in repositories]
            db_result = database_inventory.reconcile(conn, roots, LOCAL_HOST, mark_missing=False)
            command_count = _apply_commands(conn, report["proposed"]["commands"], stamp)
            service_count = _apply_services(conn, report["proposed"]["services"], stamp)
            mappings = human_ids.sync_mappings(conn, stamp)
            completed = now()
            conn.execute(
                """insert into inventory_bootstrap_runs(
                     bootstrap_key,started_at,completed_at,report_sha256,report_json,
                     backup_path,backup_sha256
                   ) values(?,?,?,?,?,?,?)""",
                (BOOTSTRAP_KEY, stamp, completed, report_sha,
                 json.dumps(report, ensure_ascii=False, sort_keys=True), str(backup), backup_sha),
            )
            integrity = conn.execute("pragma integrity_check").fetchone()[0]
            foreign_keys = conn.execute("pragma foreign_key_check").fetchall()
            if integrity != "ok" or foreign_keys:
                raise RuntimeError(f"post-apply database verification failed: {integrity} {foreign_keys!r}")
            conn.commit()
        except Exception:
            if conn.in_transaction:
                conn.rollback()
            raise
        finally:
            conn.close()
    print(json.dumps({
        "status": "PASS", "bootstrap": "applied", "bootstrap_key": BOOTSTRAP_KEY,
        "backup": str(backup), "backup_sha256": backup_sha, "report_sha256": report_sha,
        "commands_inserted": command_count, "services_inserted": service_count,
        "database_reconcile": db_result, "mappings_inserted": mappings,
        "integrity_check": "ok", "foreign_key_check": 0,
    }, sort_keys=True))
    return 0


def dispatch(argv: list[str], *, db_path: Path) -> int | None:
    if not argv or argv[0] != "inventory-bootstrap":
        return None
    parser = argparse.ArgumentParser(prog="megavault.py inventory-bootstrap")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--report", action="store_true")
    mode.add_argument("--apply", action="store_true")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args(argv[1:])
    return report_command(db_path, args.output) if args.report else apply_command(db_path)
