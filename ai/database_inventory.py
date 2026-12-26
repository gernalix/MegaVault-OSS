#!/usr/bin/env python3
"""Canonical, filesystem-backed SQLite database inventory."""

from __future__ import annotations

import argparse
import fcntl
import hashlib
import json
import os
import re
import shlex
import sqlite3
import stat
import struct
import subprocess
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable


SQLITE_HEADER = b"SQLite format 3\x00"
CLASSIFICATIONS = {
    "canonical", "derived", "cache", "browser", "test", "fixture",
    "backup", "historical", "demo",
}
SKIP_DIRS = {".git", ".gradle", ".idea", ".venv", "node_modules", "__pycache__"}
DATASETTE_UNIT_DIRS = (
    Path("/etc/systemd/system"), Path.home() / ".config/systemd/user",
    Path("/usr/local/lib/systemd/system"),
)
RECONCILE_LOCK = Path.home() / ".local" / "state" / "megavault" / "database-inventory.lock"


# Phase C records decisions and child-task inputs only. It intentionally does not
# alter any source database schema.
# Previous consultation policies describe source ownership only. An inventory
# discovery never grants Datasette or Oracle access.
def _rules(conn):
    from .installation import rows
    rules = rows(conn, 'private_consultation_rule')
    for reserved in rows(conn, 'private_reserved_file'):
        rules.append(dict(path=reserved['basename'], match_kind='reserved', decision='excluded',
                          reason='Local archives and their projections stay with the owner.'))
    return rules


def _match(rules, path):
    matches = []
    for row in rules:
        kind, pattern = row['match_kind'], row['path']
        if kind == 'reserved' and Path(path).name.casefold() == pattern.casefold():
            return row
        if (kind == 'exact' and path == pattern
                or kind == 'basename' and Path(path).name == pattern
                or kind == 'suffix' and Path(path).parts[-len(Path(pattern).parts):] == Path(pattern).parts):
            matches.append(row)
    if any(row['decision'] != 'selected' for row in matches):
        return next(row for row in matches if row['decision'] != 'selected')
    if len(matches) > 1:
        raise ValueError("ambiguous private consultation policy")
    return matches[0] if matches else None


def _consultation_policy(rules, path):
    row = _match(rules, path)
    if row and row['decision'] == 'selected':
        return dict(repo=row['repository'], needed_changes=json.loads(row['changes_json']),
                    read_source=json.loads(row['source_json']) if row['source_json'] else None)
    return None


DEFAULT_EXCLUSION_REASONS = {
    "browser": "Browser profile state is sensitive runtime/cache data, not a consultation database.",
    "cache": "Cache data is derived and rebuildable.",
    "test": "Test output is not canonical personal data.",
    "fixture": "Fixture data is not canonical personal data.",
    "backup": "Backup copies are retained for recovery, not parallel consultation.",
    "demo": "Demo data is not canonical personal data.",
    "historical": "Historical copies are retained for audit, not parallel consultation.",
}


def _table_exists(conn: sqlite3.Connection, name: str) -> bool:
    return conn.execute(
        "select 1 from sqlite_master where type='table' and name=?", (name,)
    ).fetchone() is not None


def _has_column(conn: sqlite3.Connection, table: str, column: str) -> bool:
    return any(row[1] == column for row in conn.execute(f"PRAGMA table_info({table})"))


def _normalize_remote(value: str | None) -> str | None:
    if not value:
        return None
    remote = value.strip().removesuffix(".git").rstrip("/").lower()
    if remote.startswith("git@github.com:"):
        remote = "https://github.com/" + remote.split(":", 1)[1]
    return remote


def _git(path: Path, *args: str) -> str | None:
    result = subprocess.run(
        ["git", "-C", str(path), *args], text=True,
        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=False,
    )
    return result.stdout.strip() if result.returncode == 0 else None


def _repo_candidate_paths(roots: Iterable[Path]) -> list[Path]:
    candidates: set[Path] = set()
    for raw in roots:
        root = raw.expanduser()
        if not root.is_dir():
            continue
        if (root / ".git").exists():
            candidates.add(root.resolve())
        try:
            children = root.iterdir()
        except OSError:
            continue
        for child in children:
            if child.is_dir() and (child / ".git").exists():
                candidates.add(child.resolve())
    return sorted(candidates, key=str)


def discover_git_repositories(roots: Iterable[Path]) -> list[dict[str, str | None]]:
    """Discover repositories and collapse worktrees/clones by origin, then common dir."""
    unique: dict[str, dict[str, str | None]] = {}
    for path in _repo_candidate_paths(roots):
        common = _git(path, "rev-parse", "--path-format=absolute", "--git-common-dir")
        if not common:
            continue
        origin = _normalize_remote(_git(path, "remote", "get-url", "origin"))
        identity = f"origin:{origin}" if origin else f"gitdir:{Path(common).resolve()}"
        row = {
            "identity": identity,
            "path": str(path),
            "origin": origin,
            "common_git_dir": str(Path(common).resolve()),
        }
        previous = unique.get(identity)
        if previous is None or str(path) < str(previous["path"]):
            unique[identity] = row
    return sorted(unique.values(), key=lambda row: str(row["identity"]))


def _matches_sqlite_header(fd: int) -> bool:
    size = len(SQLITE_HEADER)
    if hasattr(os, "preadv") and hasattr(os, "RWF_NOWAIT"):
        buf = bytearray(size)
        try:
            if os.preadv(fd, [buf], 0, os.RWF_NOWAIT) == size:
                # A cached header may also be hot in another application.
                return buf == SQLITE_HEADER
        except OSError:
            # A cold page, a filesystem without NOWAIT or a denied hint
            # must still get the normal blocking read.
            pass
    if hasattr(os, "posix_fadvise"):
        try:
            os.posix_fadvise(fd, 0, 0, os.POSIX_FADV_RANDOM)
        except OSError:
            pass
    if os.pread(fd, size, 0) == SQLITE_HEADER:
        return True
    if hasattr(os, "posix_fadvise"):
        try:
            os.posix_fadvise(fd, 0, 4096, os.POSIX_FADV_DONTNEED)
        except OSError:
            pass
    return False


class NegativeHeaderCache:
    """One hour of confirmed non-SQLite fingerprints, shared by completed scans."""

    record = struct.Struct("!QQQqq")
    max_records = 500_000

    def __init__(self, path: Path, boot: str, started: float):
        self.path = path
        self.header = f"MV-NEGATIVE-HEADERS-1 {boot} {int(started) // 3600}\n".encode()
        self.keys: set[bytes] = set()
        self.mode = "full"
        self.hits = self.reads = 0
        self.dirty = True
        try:
            with path.open("rb") as stream:
                if stream.readline(128) != self.header:
                    return
                checksum = stream.read(32)
                data = stream.read(self.record.size * self.max_records + 1)
        except OSError:
            return
        if (len(data) % self.record.size or hashlib.sha256(data).digest() != checksum):
            return
        size = self.record.size
        self.keys = {data[i:i + size] for i in range(0, len(data), size)}
        self.mode = "incremental"
        self.dirty = False

    def key(self, info: os.stat_result) -> bytes | None:
        try:
            return self.record.pack(info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)
        except struct.error:
            return None

    def remember(self, key: bytes) -> None:
        if len(self.keys) < self.max_records:
            self.keys.add(key)
            self.dirty = True

    def save(self) -> bool:
        if not self.dirty:
            return True
        tmp = None
        try:
            data = b"".join(self.keys)
            with tempfile.NamedTemporaryFile(dir=self.path.parent, prefix=".inventory-headers-", delete=False) as stream:
                tmp = Path(stream.name)
                stream.write(self.header)
                stream.write(hashlib.sha256(data).digest())
                stream.write(data)
            os.replace(tmp, self.path)
            return True
        except OSError:
            return False
        finally:
            if tmp is not None:
                try:
                    tmp.unlink(missing_ok=True)
                except OSError:
                    pass


def is_sqlite_file(path: Path, *, follow_symlink: bool = False, cache: NegativeHeaderCache | None = None) -> bool:
    try:
        metadata = path.stat(follow_symlinks=follow_symlink)
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_size < len(SQLITE_HEADER):
            return False
        key = None
        if cache is not None:
            key = cache.key(metadata)
            if key in cache.keys:
                cache.hits += 1
                return False
            cache.reads += 1
        flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NONBLOCK
        if not follow_symlink:
            flags |= os.O_NOFOLLOW
        fd = os.open(path, flags)
        try:
            matches = _matches_sqlite_header(fd)
            if not matches and cache is not None and key is not None and cache.key(os.fstat(fd)) == key:
                cache.remember(key)
            return matches
        finally:
            os.close(fd)
    except OSError:
        return False


def _sqlite_file_fingerprint(path: Path, *, follow_symlink: bool = False) -> tuple[object, ...] | None:
    """Capture the source state needed to reject a stale measured snapshot."""
    try:
        probe = path.resolve() if follow_symlink else path
        if not is_sqlite_file(path, follow_symlink=follow_symlink):
            return None
        metadata = probe.stat()
        # Content can legitimately advance in WAL-backed runtime databases
        # during a scan. Identity plus the SQLite signature prevents stale
        # presence/absence decisions without rejecting a valid point-in-time
        # size measurement merely because a live writer appended data.
        return (metadata.st_dev, metadata.st_ino)
    except OSError:
        return None


def discover_sqlite_files(repo_path: Path, cache: NegativeHeaderCache | None = None) -> list[Path]:
    found: list[Path] = []
    for directory, dirnames, filenames in os.walk(repo_path, followlinks=False):
        dirnames[:] = sorted(name for name in dirnames if name not in SKIP_DIRS)
        base = Path(directory)
        for name in sorted(filenames):
            candidate = base / name
            if is_sqlite_file(candidate, cache=cache):
                found.append(candidate.resolve())
    return found


def classify(path: str, *, declared: bool = False, metadata: str = "") -> str:
    text = path.lower()
    declared_text = metadata.lower()
    parts = {part.lower() for part in Path(path).parts}
    name = Path(path).name.lower()
    if "fixture" in text or "fixtures" in parts:
        return "fixture"
    if ({"test", "tests", "pytest", ".pytest_cache", "androidtest"} & parts
            or any(part.endswith("-qa") or part.startswith("pytest-") for part in parts)
            or name.startswith(("test_", "test-")) or "sync-test-" in text):
        return "test"
    if ("backup" in text or "backups" in parts or name.endswith((".bak", ".backup"))
            or ".bak." in name or "-before-" in text or ".pre-" in name):
        return "backup"
    if ("historical" in text or "legacy" in text
            or {"archive", "artifacts", "snapshots", "worktrees", "old", ".trash-1000"} & parts):
        return "historical"
    if "downloads" in parts and re.fullmatch(r".+-\d{4}-\d{2}-\d{2}-\d{4}\.db",name):
        return "historical"
    if "browser" in text or {"chrome", "google-chrome", "chromium", "firefox", "brave-browser"} & parts:
        return "browser"
    if "cache" in text or ".cache" in parts:
        return "cache"
    if "demo" in text or "sample" in text:
        return "demo"
    if declared and ("historical" in declared_text or "legacy" in declared_text):
        return "historical"
    if declared and ("canonical" in declared_text or "active" in declared_text or "runtime" in declared_text):
        return "canonical"
    return "canonical" if declared else "derived"


def _inventory_id(host_id: str | None, source_path: str) -> str:
    digest = hashlib.sha256(f"{host_id or ''}\0{source_path}".encode()).hexdigest()[:24]
    return f"DBI-{digest}"


def ensure_schema(conn: sqlite3.Connection) -> bool:
    existed = _table_exists(conn, "database_inventory")
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS database_inventory (
          inventory_id TEXT PRIMARY KEY,
          project_id INTEGER REFERENCES projects(project_id) ON UPDATE CASCADE ON DELETE SET NULL,
          project_slug TEXT,
          repository_id TEXT REFERENCES repositories(repository_id) ON UPDATE CASCADE ON DELETE SET NULL,
          repo_identity TEXT,
          repo_path TEXT,
          repo_origin TEXT,
          git_common_dir TEXT,
          host_id TEXT REFERENCES hosts(host_id) ON UPDATE CASCADE ON DELETE SET NULL,
          db_name TEXT NOT NULL,
          source_path TEXT NOT NULL,
          classification TEXT NOT NULL CHECK(classification IN ('canonical','derived','cache','browser','test','fixture','backup','historical','demo')),
          status TEXT NOT NULL,
          last_seen TEXT,
          canonical INTEGER NOT NULL DEFAULT 0 CHECK(canonical IN (0,1)),
          datasette_expose INTEGER NOT NULL DEFAULT 0 CHECK(datasette_expose IN (0,1)),
          sync_to_oracle INTEGER NOT NULL DEFAULT 0 CHECK(sync_to_oracle IN (0,1)),
          declared INTEGER NOT NULL DEFAULT 0 CHECK(declared IN (0,1)),
          legacy_source TEXT,
          notes TEXT,
          logical_size_bytes INTEGER CHECK(logical_size_bytes IS NULL OR logical_size_bytes>=0),
          disk_size_bytes INTEGER CHECK(disk_size_bytes IS NULL OR disk_size_bytes>=0),
          wal_size_bytes INTEGER CHECK(wal_size_bytes IS NULL OR wal_size_bytes>=0),
          shm_size_bytes INTEGER CHECK(shm_size_bytes IS NULL OR shm_size_bytes>=0),
          measurement_at TEXT,
          measurement_source TEXT,
          datasette_observed INTEGER CHECK(datasette_observed IN (0,1) OR datasette_observed IS NULL),
          datasette_observed_at TEXT,
          datasette_source TEXT,
          integrity_checked_at TEXT,
          integrity_status TEXT CHECK(integrity_status IN ('ok','failed') OR integrity_status IS NULL),
          UNIQUE(host_id, source_path)
        )
        """
    )
    conn.execute(
        """
        CREATE INDEX IF NOT EXISTS idx_database_inventory_project
          ON database_inventory(project_id, classification, status)
        """
    )
    for column, definition in (
        ("logical_size_bytes", "INTEGER CHECK(logical_size_bytes IS NULL OR logical_size_bytes>=0)"),
        ("disk_size_bytes", "INTEGER CHECK(disk_size_bytes IS NULL OR disk_size_bytes>=0)"),
        ("wal_size_bytes", "INTEGER CHECK(wal_size_bytes IS NULL OR wal_size_bytes>=0)"),
        ("shm_size_bytes", "INTEGER CHECK(shm_size_bytes IS NULL OR shm_size_bytes>=0)"),
        ("measurement_at", "TEXT"),
        ("measurement_source", "TEXT"),
        ("datasette_observed", "INTEGER CHECK(datasette_observed IN (0,1) OR datasette_observed IS NULL)"),
        ("datasette_observed_at", "TEXT"),
        ("datasette_source", "TEXT"),
        ("integrity_checked_at", "TEXT"),
        ("integrity_status", "TEXT CHECK(integrity_status IN ('ok','failed') OR integrity_status IS NULL)"),
        ("volume_key", "TEXT"),
        ("file_identity", "TEXT"),
        ("file_version", "TEXT"),
        ("base_version", "TEXT"),
        ("content_sha256", "TEXT"),
        ("duplicate_of", "TEXT REFERENCES database_inventory(inventory_id) ON DELETE SET NULL"),
        ("duplicate_kind", "TEXT"),
        ("owner_basis", "TEXT"),
    ):
        if not _has_column(conn, "database_inventory", column):
            conn.execute(f"ALTER TABLE database_inventory ADD COLUMN {column} {definition}")
    conn.execute(
        """
        CREATE INDEX IF NOT EXISTS idx_database_inventory_repo
          ON database_inventory(repo_identity, source_path)
        """
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_database_inventory_observation "
        "ON database_inventory(host_id, status, measurement_at)"
    )
    # This is a read view, so replace it atomically inside the caller transaction
    # when additive columns are introduced. It never owns inventory state.
    # Do not expand a view while an older registry is still bootstrapping its joins.
    view = conn.execute("SELECT sql FROM sqlite_master WHERE type='view' AND name='database_inventory_read'").fetchone()
    if view and "i.duplicate_of" not in view[0]:
        conn.execute("DROP VIEW database_inventory_read")
    conn.execute(
        """
        CREATE VIEW IF NOT EXISTS database_inventory_read AS
        SELECT
          i.inventory_id,
          i.project_id,
          p.slug AS project_slug,
          p.name AS project_name,
          i.repository_id,
          r.location AS repository_location,
          r.kind AS repository_kind,
          r.branch AS repository_branch,
          r.head AS repository_head,
          r.status AS repository_status,
          r.canonical AS repository_canonical,
          r.worktree_path AS repository_worktree_path,
          r.remote_url AS repository_remote_url,
          r.runtime_path AS repository_runtime_path,
          i.host_id,
          h.name AS host_name,
          h.kind AS host_kind,
          h.os AS host_os,
          i.db_name,
          i.source_path,
          i.classification,
          i.status,
          i.last_seen,
          i.canonical,
          i.datasette_expose,
          i.sync_to_oracle,
          i.declared,
          i.repo_identity,
          i.repo_path,
          i.repo_origin,
          i.git_common_dir,
          i.legacy_source,
          i.notes,
          i.logical_size_bytes,
          i.disk_size_bytes,
          i.wal_size_bytes,
          i.shm_size_bytes,
          i.measurement_at,
          i.measurement_source,
          i.datasette_observed,
          i.datasette_observed_at,
          i.datasette_source,
          i.integrity_checked_at,
          i.integrity_status,
          i.volume_key,
          i.duplicate_of,
          i.duplicate_kind,
          i.owner_basis
        FROM database_inventory AS i
        LEFT JOIN projects AS p ON p.project_id=i.project_id
        LEFT JOIN repositories AS r ON r.repository_id=i.repository_id
        LEFT JOIN hosts AS h ON h.host_id=i.host_id
        """
    )
    return not existed


def _phase_c_exclusion_reason(source_path: str, classification: str, rules=()) -> str | None:
    from . import runtime_db
    candidate = Path(source_path).expanduser()
    try:
        resolved = candidate.resolve(strict=False)
        protected = {"private-settings.sqlite", "private-archive.sqlite", "megavault.sqlite"}
        protected.update(rule["path"].casefold() for rule in rules if rule["match_kind"] == "reserved")
        if any(path.name.casefold() in protected or path.name.casefold().endswith(("-wal", "-shm", "-journal"))
               for path in (candidate, resolved)):
            return "Local registries, settings and archives are private."
        if runtime_db.is_canonical_database(resolved) or (
                resolved.exists() and runtime_db.RUNTIME_DB.exists() and resolved.samefile(runtime_db.RUNTIME_DB)):
            return "The operational registry is private. Use a separate approved projection."
    except (OSError, RuntimeError):
        return "Cannot verify the local source identity."
    rule = _match(rules, source_path)
    if rule and rule['decision'] == 'excluded':
        return rule['reason']
    if classification in DEFAULT_EXCLUSION_REASONS:
        return DEFAULT_EXCLUSION_REASONS[classification]
    if "/exports/sync-test-" in source_path:
        return "End-to-end sync test output is not canonical personal data."
    return None


def apply_phase_c_decisions(conn: sqlite3.Connection) -> tuple[dict[str, int], list[dict[str, object]]]:
    """Honor prior explicit grants without promoting newly discovered files."""
    rules = _rules(conn)
    counts = {"selected": 0, "excluded": 0, "blocked": 0}
    decisions: list[dict[str, object]] = []
    rows = conn.execute(
        "select inventory_id,source_path,classification,host_id,volume_key,datasette_expose,sync_to_oracle "
        "from database_inventory order by inventory_id"
    ).fetchall()
    for inventory_id, source_path, classification, host_id, volume_key, exposed, synced in rows:
        selected = _consultation_policy(rules, source_path)
        match = _match(rules, source_path)
        blocked = match['reason'] if match and match['decision'] == 'blocked' else None
        excluded = _phase_c_exclusion_reason(source_path, classification, rules)
        if selected and not excluded:
            if exposed:
                decision = "selected"
                reason = "Retain the existing private consultation decision."
                expose, sync = 1, int(bool(synced) and host_id != "H0002")
            else:
                decision, reason = "excluded", "The source has no approved private projection."
                expose, sync = 0, 0
        elif blocked:
            decision, reason, expose, sync = "blocked", blocked, 0, 0
        elif excluded or volume_key:
            decision, reason, expose, sync = "excluded", excluded or "Local volume discovery only.", 0, 0
        else:
            raise RuntimeError("undecided database inventory row")
        conn.execute(
            """update database_inventory set datasette_expose=?,sync_to_oracle=?
                where inventory_id=? and (datasette_expose<>? or sync_to_oracle<>?)""",
            (expose, sync, inventory_id, expose, sync),
        )
        counts[decision] += 1
        decisions.append({
            "inventory_id": inventory_id, "decision": decision,
            "datasette_expose": bool(expose), "sync_to_oracle": bool(sync), "reason": reason,
        })
    return counts, decisions


def build_phase_c_plan(conn: sqlite3.Connection, decisions: list[dict[str, object]]) -> dict[str, object]:
    rules = _rules(conn)
    denied = {decision['inventory_id'] for decision in decisions if decision['decision'] == 'blocked'}
    blocked_reasons = {decision['inventory_id']: decision['reason'] for decision in decisions
                       if decision['inventory_id'] in denied}
    selected = []
    for row in conn.execute(
        """select i.inventory_id,i.project_id,i.project_slug,i.source_path,
                  i.datasette_expose,i.sync_to_oracle,i.host_id,h.name
             from database_inventory i left join hosts h on h.host_id=i.host_id
            where i.datasette_expose=1 order by i.project_slug,i.source_path"""
    ):
        policy = _consultation_policy(rules, row[3])
        if not policy:
            raise RuntimeError("missing consultation policy")
        item = {
            "inventory_id": row[0], "project_id": row[1], "project_slug": row[2],
            "repo": policy["repo"], "source_path": row[3],
            "datasette_expose": bool(row[4]), "sync_to_oracle": bool(row[5]),
            "host_id": row[6], "host": row[7],
            "needed_changes": policy["needed_changes"],
        }
        if policy.get("read_source"):
            item["read_source"] = policy["read_source"]
        selected.append(item)
    excluded_summary = []
    for classification, count in conn.execute(
        """select classification,count(*) from database_inventory
             where datasette_expose=0 and inventory_id not in ({})
             group by classification order by classification""".format(
                 ",".join("?" for _ in sorted(denied))
             ),
        tuple(sorted(denied)),
    ):
        excluded_summary.append({
            "classification": classification, "count": count,
            "reason": "Excluded by the explicit Phase C decision policy; see decisions for row-level reasons.",
        })
    blocked = [
        {"inventory_id": row[0], "project_id": row[1], "project_slug": row[2],
         "source_path": row[3], "host_id": row[4], "reason": blocked_reasons[row[0]]}
        for row in conn.execute(
            """select inventory_id,project_id,project_slug,source_path,host_id
                 from database_inventory where inventory_id in ({}) order by source_path""".format(
                     ",".join("?" for _ in sorted(denied))
                 ),
            tuple(sorted(denied)),
        )
    ]
    grouped_tasks: dict[tuple[int, str | None], dict[str, object]] = {}
    for item in selected:
        if not item["needed_changes"]:
            continue
        key = (int(item["project_id"]), item["repo"])
        task = grouped_tasks.setdefault(key, {
            "task_key": f"phase-c-{item['project_slug']}-datasette-friendly",
            "project_id": item["project_id"], "project_slug": item["project_slug"],
            "repo": item["repo"], "inventory_ids": [], "source_paths": [],
            "needed_changes": [],
            "acceptance": [
                "Implement changes only in the code that creates or migrates the source schema, never by patching a live database.",
                "Preserve useful raw values and timestamps for audit and sorting.",
                "Prove idempotent generation or migration plus SQLite integrity and foreign-key checks.",
            ],
        })
        task["inventory_ids"].append(item["inventory_id"])
        task["source_paths"].append(item["source_path"])
        for change in item["needed_changes"]:
            if change not in task["needed_changes"]:
                task["needed_changes"].append(change)
        if item.get("read_source"):
            task["read_source"] = item["read_source"]
    return {
        "selected": selected, "excluded_summary": excluded_summary,
        "unowned_or_blocked": blocked, "decisions": decisions,
        "repo_tasks": sorted(grouped_tasks.values(), key=lambda task: str(task["task_key"])),
    }


def _declared_paths(path: str | None, notes: str | None) -> list[str]:
    values: list[str] = []
    if path and (_looks_like_database_path(path) or is_sqlite_file(Path(path))):
        values.append(path)
    for token in (notes or "").split(";"):
        if "=" not in token:
            continue
        key, value = token.split("=", 1)
        if (
            key.strip().lower() in {"db", "path", "index", "database"}
            and value.startswith("/")
            and (_looks_like_database_path(value) or is_sqlite_file(Path(value)))
        ):
            values.append(value)
    return list(dict.fromkeys(values))


def _looks_like_database_path(value: str) -> bool:
    return Path(value).name.lower().endswith((".db", ".db3", ".sqlite", ".sqlite3"))


def migrate_legacy_inventory(conn: sqlite3.Connection) -> int:
    """Move database-only legacy rows into the canonical inventory and retire them."""
    ensure_schema(conn)
    migrated = 0
    if _table_exists(conn, "data_assets"):
        rows = conn.execute(
            """select data_asset_id, project_id, host_id, name, asset_type, path,
                      coalesce(status,''), coalesce(notes,'') from data_assets"""
        ).fetchall()
        retired: list[str] = []
        for asset_id, project_id, host_id, name, asset_type, path, status, notes in rows:
            marker = f"{name} {asset_type} {path or ''} {notes}".lower()
            if "sqlite" not in marker and not any(
                str(path or "").lower().endswith(ext) for ext in (".db", ".db3", ".sqlite3")
            ):
                continue
            paths = _declared_paths(path, notes)
            if not paths:
                continue
            for source_path in paths:
                metadata = f"{asset_type} {status} {notes}"
                _upsert_declared(
                    conn, source_path, project_id, host_id, name, metadata,
                    legacy_source=f"data_assets:{asset_id}",
                )
                migrated += 1
            retired.append(asset_id)
        conn.executemany("delete from data_assets where data_asset_id=?", ((x,) for x in retired))
    if _table_exists(conn, "project_components"):
        rows = conn.execute(
            """select component_id, project_id, component, type, path, purpose
                 from project_components
                where lower(type) like '%sqlite%'"""
        ).fetchall()
        for component_id, project_id, component, kind, path, purpose in rows:
            _upsert_declared(
                conn, path, project_id, None, component, f"{kind} {purpose}",
                legacy_source=f"project_components:{component_id}",
            )
            migrated += 1
        conn.executemany("delete from project_components where component_id=?", ((r[0],) for r in rows))
    for inventory_id, source_path, metadata, legacy_source, host_id in conn.execute(
        "select inventory_id,source_path,coalesce(notes,''),coalesce(legacy_source,''),host_id from database_inventory where declared=1"
    ).fetchall():
        if host_id == "H0001" and Path(source_path).is_dir():
            conn.execute("delete from database_inventory where inventory_id=?", (inventory_id,))
            continue
        classification = classify(source_path, declared=True, metadata=metadata)
        normalized_sources = ",".join(dict.fromkeys(filter(None, legacy_source.split(","))))
        conn.execute(
            """update database_inventory
                  set classification=?,canonical=?,legacy_source=?
                where inventory_id=?
                  and (classification<>? or canonical<>? or legacy_source<>?)""",
            (classification, int(classification == "canonical"), normalized_sources, inventory_id,
             classification, int(classification == "canonical"), normalized_sources),
        )
    return migrated


def _project_slug(conn: sqlite3.Connection, project_id: int | None) -> str | None:
    if project_id is None:
        return None
    row = conn.execute("select slug from projects where project_id=?", (project_id,)).fetchone()
    return row[0] if row else None


def _upsert_declared(
    conn: sqlite3.Connection, source_path: str, project_id: int | None,
    host_id: str | None, name: str, metadata: str, *, legacy_source: str,
) -> None:
    host_id = host_id or "H0001"
    local = host_id in (None, "H0001")
    present = local and is_sqlite_file(Path(source_path), follow_symlink=True)
    classification = classify(source_path, declared=True, metadata=metadata)
    status = "present" if present else ("missing" if local else "remote_declared")
    seen = datetime.now(timezone.utc).isoformat() if present else None
    conn.execute(
        """
        INSERT INTO database_inventory(
          inventory_id,project_id,project_slug,host_id,db_name,source_path,
          classification,status,last_seen,canonical,datasette_expose,sync_to_oracle,
          declared,legacy_source,notes
        ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
        ON CONFLICT(host_id,source_path) DO UPDATE SET
          project_id=coalesce(excluded.project_id,database_inventory.project_id),
          project_slug=coalesce(excluded.project_slug,database_inventory.project_slug),
          db_name=excluded.db_name, classification=excluded.classification,
          status=excluded.status, last_seen=coalesce(excluded.last_seen,database_inventory.last_seen),
          canonical=excluded.canonical,
          declared=1,
          legacy_source=trim(coalesce(database_inventory.legacy_source||',','')||excluded.legacy_source,','),
          notes=coalesce(database_inventory.notes,excluded.notes)
        """,
        (_inventory_id(host_id, source_path), project_id, _project_slug(conn, project_id),
         host_id, Path(source_path).name or name, source_path, classification, status,
         seen, int(classification == "canonical"), 0, 0, 1,
         legacy_source, metadata),
    )


def _registered_repositories(conn: sqlite3.Connection) -> list[dict[str, object]]:
    cursor = conn.execute(
        """select r.repository_id,r.project_id,p.slug,r.host_id,r.worktree_path,r.remote_url,r.canonical
             from repositories r join projects p on p.project_id=r.project_id
            where r.worktree_path is not null"""
    )
    columns = [item[0] for item in cursor.description]
    return [dict(zip(columns, row)) for row in cursor.fetchall()]


def _reconcile_inputs(
    conn: sqlite3.Connection, roots: Iterable[Path] | None, host_id: str,
) -> dict[str, object]:
    registered = _registered_repositories(conn)
    configured = [Path(str(row["worktree_path"])) for row in registered]
    scan_roots = list(roots or configured)
    inventory = [
        (str(inventory_id), str(source_path), int(declared))
        for inventory_id, source_path, declared in conn.execute(
            """select inventory_id,source_path,declared from database_inventory
                 where host_id=? and (declared=1 or volume_key is null) order by inventory_id""", (host_id,)
        )
    ]
    declared = [(inventory_id, source_path) for inventory_id, source_path, flag in inventory if flag]
    payload = {
        "host_id": host_id,
        "registered": registered,
        "inventory": inventory,
        "scan_roots": [str(path) for path in scan_roots],
    }
    fingerprint = hashlib.sha256(
        json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()
    return {
        "host_id": host_id,
        "registered": registered, "inventory": inventory, "declared": declared,
        "scan_roots": scan_roots, "fingerprint": fingerprint,
    }


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def measure_sqlite(path: Path, *, check_integrity: bool = False) -> dict[str, object] | None:
    """Measure one local SQLite file without taking a source write lock.

    A missing or unreadable source remains unmeasured rather than being reported
    as a zero-byte database. WAL/SHM absence is observable on a present local
    source, and is therefore accurately recorded as zero.
    """
    try:
        probe = path.resolve() if path.is_symlink() else path
    except OSError:
        return None
    if not is_sqlite_file(probe):
        return None
    try:
        base_size = probe.stat().st_size
        wal = probe.with_name(probe.name + "-wal")
        shm = probe.with_name(probe.name + "-shm")
        wal_size = wal.stat().st_size if wal.is_file() else 0
        shm_size = shm.stat().st_size if shm.is_file() else 0
    except OSError:
        return None
    result: dict[str, object] = {
        "disk_size_bytes": base_size + wal_size + shm_size,
        "wal_size_bytes": wal_size,
        "shm_size_bytes": shm_size,
        "measurement_at": _utc_now(),
        "measurement_source": "stat",
        "logical_size_bytes": None,
        "integrity_checked_at": None,
        "integrity_status": None,
    }
    try:
        uri = probe.absolute().as_uri() + "?mode=ro"
        with sqlite3.connect(uri, uri=True, timeout=0.2) as source:
            source.execute("PRAGMA query_only=ON")
            page_count = source.execute("PRAGMA page_count").fetchone()[0]
            page_size = source.execute("PRAGMA page_size").fetchone()[0]
            result["logical_size_bytes"] = int(page_count) * int(page_size)
            result["measurement_source"] = "stat+sqlite_pragma"
            if check_integrity:
                result["integrity_status"] = (
                    "ok" if source.execute("PRAGMA quick_check").fetchone()[0] == "ok" else "failed"
                )
                result["integrity_checked_at"] = _utc_now()
    except sqlite3.Error:
        # The stat result remains valid; a live writer or a damaged header must
        # not turn it into a fabricated logical-size/integrity assertion.
        pass
    return result


def discover_datasette_observations() -> dict[str, tuple[bool, str]]:
    """Return only database paths explicitly named by a local Datasette unit.

    Absence from these bounded configuration locations means unknown, never a
    claimed negative deployment state. Unit files are configuration evidence;
    this function does not execute, restart, or contact Datasette.
    """
    found: dict[str, tuple[bool, str]] = {}
    for directory in DATASETTE_UNIT_DIRS:
        if not directory.is_dir():
            continue
        for unit in sorted(directory.glob("*.service")):
            try:
                lines = unit.read_text(encoding="utf-8", errors="replace").splitlines()
            except OSError:
                continue
            for line in lines:
                if not line.startswith("ExecStart=") or "datasette" not in line.lower():
                    continue
                try:
                    tokens = shlex.split(line.partition("=")[2])
                except ValueError:
                    continue
                for token in tokens:
                    candidate = Path(token)
                    if token.startswith("/") and is_sqlite_file(candidate):
                        found[str(candidate.resolve())] = (True, f"systemd:{unit}")
    return found


def _write_measurement(
    conn: sqlite3.Connection, inventory_id: str, measurement: dict[str, object] | None,
    datasette: tuple[bool, str] | None,
) -> None:
    if measurement is None:
        current = conn.execute(
            "select logical_size_bytes,disk_size_bytes,wal_size_bytes,shm_size_bytes,measurement_source "
            "from database_inventory where inventory_id=?", (inventory_id,)
        ).fetchone()
        if current == (None, None, None, None, "path_missing"):
            return
        conn.execute(
            """UPDATE database_inventory SET logical_size_bytes=NULL,disk_size_bytes=NULL,
                 wal_size_bytes=NULL,shm_size_bytes=NULL,measurement_at=?,measurement_source='path_missing',
                 datasette_observed=NULL,datasette_observed_at=NULL,datasette_source=NULL
               WHERE inventory_id=?""",
            (_utc_now(), inventory_id),
        )
        return
    observed, source = datasette if datasette is not None else (None, None)
    current = conn.execute(
        """select logical_size_bytes,disk_size_bytes,wal_size_bytes,shm_size_bytes,
                  measurement_source,datasette_observed,datasette_source,integrity_status
             from database_inventory where inventory_id=?""", (inventory_id,)
    ).fetchone()
    proposed = (
        measurement["logical_size_bytes"], measurement["disk_size_bytes"],
        measurement["wal_size_bytes"], measurement["shm_size_bytes"],
        measurement["measurement_source"], observed, source,
        measurement["integrity_status"] if measurement["integrity_status"] is not None
        else (current[7] if current else None),
    )
    if current == proposed:
        return
    conn.execute(
        """UPDATE database_inventory SET logical_size_bytes=?,disk_size_bytes=?,wal_size_bytes=?,
             shm_size_bytes=?,measurement_at=?,measurement_source=?,datasette_observed=?,
             datasette_observed_at=?,datasette_source=?,integrity_checked_at=
             coalesce(?,integrity_checked_at),integrity_status=coalesce(?,integrity_status)
           WHERE inventory_id=?""",
        (
            measurement["logical_size_bytes"], measurement["disk_size_bytes"],
            measurement["wal_size_bytes"], measurement["shm_size_bytes"],
            measurement["measurement_at"], measurement["measurement_source"], observed,
            measurement["measurement_at"] if observed is not None else None, source,
            measurement["integrity_checked_at"], measurement["integrity_status"], inventory_id,
        ),
    )


def _collect_reconciliation_snapshot(
    inputs: dict[str, object], *, check_integrity: bool = False,
    datasette_observations: dict[str, tuple[bool, str]] | None = None,
    header_cache: NegativeHeaderCache | None = None,
) -> dict[str, object]:
    """Perform filesystem and source-database I/O without a MegaVault write lock."""
    host_id = str(inputs["host_id"])
    registered = list(inputs["registered"])
    scan_roots = list(inputs["scan_roots"])
    discovered_repos = discover_git_repositories(scan_roots)
    by_path = {str(Path(str(r["worktree_path"])).resolve()): r for r in registered if Path(str(r["worktree_path"])).exists()}
    by_origin = {_normalize_remote(str(r["remote_url"])): r for r in registered if r["remote_url"]}
    now = _utc_now()
    datasette_observations = (
        discover_datasette_observations() if datasette_observations is None else datasette_observations
    )
    discovered: list[dict[str, object]] = []
    for repo in discovered_repos:
        mapping = by_path.get(str(repo["path"])) or by_origin.get(repo["origin"])
        project_id = int(mapping["project_id"]) if mapping else None
        repository_id = str(mapping["repository_id"]) if mapping else None
        project_slug = str(mapping["slug"]) if mapping else None
        row_host = str(mapping["host_id"] or host_id) if mapping else host_id
        for db_path in discover_sqlite_files(Path(str(repo["path"])), cache=header_cache):
            source_path = str(db_path)
            inventory_id = _inventory_id(row_host, source_path)
            classification = classify(source_path)
            discovered.append({
                "inventory_id": inventory_id, "project_id": project_id,
                "project_slug": project_slug, "repository_id": repository_id,
                "repo": repo, "host_id": row_host, "db_name": db_path.name,
                "source_path": source_path, "classification": classification,
                "measurement": measure_sqlite(db_path, check_integrity=check_integrity),
                "source_fingerprint": _sqlite_file_fingerprint(db_path),
                "datasette": datasette_observations.get(source_path),
            })
    discovered_ids = {str(item["inventory_id"]) for item in discovered}
    declared: list[dict[str, object]] = []
    for inventory_id, source_path in inputs["declared"]:
        if inventory_id in discovered_ids:
            continue
        declared.append({
            "inventory_id": inventory_id, "source_path": source_path,
            "measurement": measure_sqlite(Path(source_path), check_integrity=check_integrity),
            "source_fingerprint": _sqlite_file_fingerprint(
                Path(source_path), follow_symlink=True,
            ),
            "datasette": datasette_observations.get(source_path),
        })
    accounted_ids = discovered_ids | {str(item["inventory_id"]) for item in declared}
    absence_checks = [
        {
            "source_path": source_path,
            "source_fingerprint": _sqlite_file_fingerprint(Path(source_path)),
        }
        for inventory_id, source_path, _declared in inputs["inventory"]
        if inventory_id not in accounted_ids
    ]
    return {
        "fingerprint": inputs["fingerprint"], "now": now,
        "discovered_repos": discovered_repos, "discovered": discovered,
        "declared": declared, "absence_checks": absence_checks,
        "datasette_observations": datasette_observations,
    }


def _snapshot_sources_unchanged(snapshot: dict[str, object]) -> bool:
    for item in snapshot["discovered"]:
        if _sqlite_file_fingerprint(Path(str(item["source_path"]))) != item["source_fingerprint"]:
            return False
    for item in snapshot["declared"]:
        if _sqlite_file_fingerprint(
            Path(str(item["source_path"])), follow_symlink=True,
        ) != item["source_fingerprint"]:
            return False
    for item in snapshot["absence_checks"]:
        if _sqlite_file_fingerprint(Path(str(item["source_path"]))) != item["source_fingerprint"]:
            return False
    return True


def _apply_reconciliation_snapshot(
    conn: sqlite3.Connection, snapshot: dict[str, object], host_id: str,
    *, mark_missing: bool = True,
) -> dict[str, int]:
    """Atomically apply a precondition-checked reconciliation snapshot."""
    now = str(snapshot["now"])
    seen_ids: set[str] = set()
    for item in snapshot["discovered"]:
        repo = item["repo"]
        conn.execute(
            """
            INSERT INTO database_inventory(
              inventory_id,project_id,project_slug,repository_id,repo_identity,repo_path,
              repo_origin,git_common_dir,host_id,db_name,source_path,classification,status,
              last_seen,canonical,datasette_expose,sync_to_oracle,declared
            ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,0)
            ON CONFLICT(host_id,source_path) DO UPDATE SET
              project_id=excluded.project_id,project_slug=excluded.project_slug,
              repository_id=excluded.repository_id,repo_identity=excluded.repo_identity,
              repo_path=excluded.repo_path,repo_origin=excluded.repo_origin,
              git_common_dir=excluded.git_common_dir,db_name=excluded.db_name,
              status='present',last_seen=excluded.last_seen
            WHERE database_inventory.project_id IS NOT excluded.project_id
               OR database_inventory.project_slug IS NOT excluded.project_slug
               OR database_inventory.repository_id IS NOT excluded.repository_id
               OR database_inventory.repo_identity IS NOT excluded.repo_identity
               OR database_inventory.repo_path IS NOT excluded.repo_path
               OR database_inventory.repo_origin IS NOT excluded.repo_origin
               OR database_inventory.git_common_dir IS NOT excluded.git_common_dir
               OR database_inventory.db_name IS NOT excluded.db_name
               OR database_inventory.status<>'present'
            """,
            (
                item["inventory_id"], item["project_id"], item["project_slug"],
                item["repository_id"], repo["identity"], repo["path"], repo["origin"],
                repo["common_git_dir"], item["host_id"], item["db_name"],
                item["source_path"], item["classification"], "present", now,
                int(item["classification"] == "canonical"), 0, 0,
            ),
        )
        inventory_id = str(item["inventory_id"])
        seen_ids.add(inventory_id)
        _write_measurement(conn, inventory_id, item["measurement"], item["datasette"])
    # Runtime databases deliberately declared outside a repository are exact
    # targets, not a private-home discovery fallback.
    for item in snapshot["declared"]:
        inventory_id = str(item["inventory_id"])
        measurement = item["measurement"]
        if measurement is None:
            conn.execute(
                "update database_inventory set status='missing' where inventory_id=? and status<>'missing'",
                (inventory_id,),
            )
        else:
            conn.execute(
                "update database_inventory set status='present',last_seen=? where inventory_id=?",
                (now, inventory_id),
            )
        _write_measurement(conn, inventory_id, measurement, item["datasette"])
    if mark_missing and seen_ids:
        placeholders = ",".join("?" for _ in seen_ids)
        conn.execute(
            f"update database_inventory set status='missing' where declared=0 and volume_key is null and host_id=? and status<>'missing' and inventory_id not in ({placeholders})",
            (host_id, *sorted(seen_ids)),
        )
    elif mark_missing:
        conn.execute("update database_inventory set status='missing' where declared=0 and volume_key is null and host_id=? and status<>'missing'", (host_id,))
    declared = conn.execute("select count(*) from database_inventory where declared=1").fetchone()[0]
    if mark_missing:
        missing_ids = conn.execute(
            "select inventory_id from database_inventory where volume_key is null and host_id=? and status='missing'", (host_id,)
        ).fetchall()
        for (inventory_id,) in missing_ids:
            _write_measurement(conn, str(inventory_id), None, None)
    return {
        "repositories": len(snapshot["discovered_repos"]), "sqlite_files": len(seen_ids),
        "declared": declared,
        "datasette_observed": sum(1 for path in snapshot["datasette_observations"] if path in {
            str(row[0]) for row in conn.execute("select source_path from database_inventory where host_id=?", (host_id,))
        }),
    }


def reconcile(
    conn: sqlite3.Connection, roots: Iterable[Path] | None = None,
    host_id: str = "H0001", *, mark_missing: bool = True,
    check_integrity: bool = False,
    datasette_observations: dict[str, tuple[bool, str]] | None = None,
) -> dict[str, int]:
    ensure_schema(conn)
    inputs = _reconcile_inputs(conn, roots, host_id)
    snapshot = _collect_reconciliation_snapshot(
        inputs, check_integrity=check_integrity,
        datasette_observations=datasette_observations,
    )
    return _apply_reconciliation_snapshot(conn, snapshot, host_id, mark_missing=mark_missing)


def reconcile_command(db_path: Path, roots: list[str], host_id: str, *, check_integrity: bool = False,
                      volumes: bool = False, complete: bool = False) -> int:
    command_started = time.perf_counter()
    scan_seconds = 0.0
    write_lock_seconds = 0.0
    write_lock_acquire_seconds = 0.0
    RECONCILE_LOCK.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    with RECONCILE_LOCK.open("a+", encoding="utf-8") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            print(json.dumps({"status": "BLOCKED", "reason": "reconcile_lock_held"}, sort_keys=True))
            return 75
        conn = sqlite3.connect(db_path)
        conn.execute("PRAGMA foreign_keys=ON")
        try:
            from . import database_volumes
            volume_mode = volumes or (not roots and host_id == "H0001" and not check_integrity
                                      and _table_exists(conn, "database_inventory_volumes"))
            if volume_mode:
                try:
                    if not _table_exists(conn, "database_inventory_volumes"):
                        with conn:
                            conn.execute("BEGIN IMMEDIATE")
                            ensure_schema(conn)
                            database_volumes.ensure_schema(conn)
                    result = database_volumes.reconcile(
                        conn, RECONCILE_LOCK.parent / "inventory-headers", complete=complete)
                except (OSError, RuntimeError, sqlite3.Error, subprocess.SubprocessError) as exc:
                    reason = getattr(exc, "sqlite_errorname", type(exc).__name__)
                    if str(exc) in ("mount_changed", "inventory_inputs_changed", "unknown_system_root"):
                        reason = str(exc)
                    print(json.dumps({"status": "BLOCKED", "reason": reason}))
                    return 75 if reason in ("SQLITE_BUSY", "SQLITE_LOCKED", "mount_changed",
                                            "inventory_inputs_changed") else 2
                print(json.dumps({"status": "PASS", "mode": "volumes", **result}, sort_keys=True))
                return 0
            lock_started = time.perf_counter()
            conn.execute("BEGIN IMMEDIATE")
            lock_acquired = time.perf_counter()
            migrated = migrate_legacy_inventory(conn)
            conn.commit()
            write_lock_acquire_seconds += lock_acquired - lock_started
            write_lock_seconds += time.perf_counter() - lock_acquired
            scan_roots = [Path(root) for root in roots] if roots else None
            cache = None
            if not check_integrity:
                try:
                    boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
                    cache = NegativeHeaderCache(RECONCILE_LOCK.with_name("inventory-negative-headers.cache"),
                                                boot, time.time())
                except OSError:
                    pass
            for attempt in range(2):
                inputs = _reconcile_inputs(conn, scan_roots, host_id)
                scan_started = time.perf_counter()
                snapshot = _collect_reconciliation_snapshot(
                    inputs, check_integrity=check_integrity, header_cache=cache,
                )
                scan_seconds += time.perf_counter() - scan_started
                lock_started = time.perf_counter()
                conn.execute("BEGIN IMMEDIATE")
                lock_acquired = time.perf_counter()
                current = _reconcile_inputs(conn, scan_roots, host_id)
                if (
                    current["fingerprint"] != snapshot["fingerprint"]
                    or not _snapshot_sources_unchanged(snapshot)
                ):
                    conn.rollback()
                    write_lock_acquire_seconds += lock_acquired - lock_started
                    write_lock_seconds += time.perf_counter() - lock_acquired
                    if attempt == 0:
                        continue
                    print(json.dumps({
                        "status": "BLOCKED", "reason": "inventory_inputs_changed_twice",
                    }, sort_keys=True))
                    return 75
                result = _apply_reconciliation_snapshot(conn, snapshot, host_id)
                conn.commit()
                write_lock_acquire_seconds += lock_acquired - lock_started
                write_lock_seconds += time.perf_counter() - lock_acquired
                break
            cache_saved = cache.save() if cache is not None else False
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()
    print(json.dumps({
        "status": "PASS", "migrated": migrated, **result,
        "header_scan": cache.mode if cache is not None else "full",
        "negative_header_hits": cache.hits if cache is not None else 0,
        "header_probes": cache.reads if cache is not None else None,
        "header_cache_saved": cache_saved,
        "elapsed_ms": round((time.perf_counter() - command_started) * 1000),
        "scan_ms": round(scan_seconds * 1000),
        "write_lock_acquire_ms": round(write_lock_acquire_seconds * 1000),
        "write_lock_ms": round(write_lock_seconds * 1000),
    }, sort_keys=True))
    return 0


def _selection_locks(stack, canonical_lock: Path) -> None:
    # Same acquisition order as the inventory migration owner. Older shared
    # state directories may contain read-only lock files with no private data.
    for path in (RECONCILE_LOCK, canonical_lock):
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        parent = path.parent.lstat()
        if not stat.S_ISDIR(parent.st_mode) or parent.st_uid != os.getuid() or parent.st_mode & 0o022:
            raise PermissionError("Unsafe registry lock directory")
        fd = os.open(path, os.O_CREAT | os.O_WRONLY | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
        stack.callback(os.close, fd)
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1:
            raise PermissionError("Unsafe registry lock file")
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)


def selection_command(db_path: Path, output: Path | None) -> int:
    """Export a new, owner-only plan. Never grant permissions on discovery."""
    from . import private_storage as storage
    from contextlib import ExitStack
    from .runtime_db import CANONICAL_LOCK, COMPATIBILITY_DB, RUNTIME_DB, RUNTIME_DIR

    # Only the existing canonical link to the physical database is allowed.
    if db_path.absolute() == COMPATIBILITY_DB and db_path.is_symlink():
        if db_path.resolve(strict=True) != RUNTIME_DB:
            raise ValueError("Unexpected registry target")
        db_path = RUNTIME_DB
    if output is None:
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
        output = RUNTIME_DIR / "exports" / f"consultation-{stamp}.json"
    target = storage.outside_git(output)
    directory = storage.private_dir(target.parent)
    if os.path.lexists(target) or target.suffix != ".json":
        raise ValueError("Choose a new private JSON output")
    with ExitStack() as stack, tempfile.TemporaryDirectory(dir=directory) as tmp:
        if storage.outside_git(db_path) == RUNTIME_DB:
            _selection_locks(stack, CANONICAL_LOCK)
        staged = Path(tmp) / "plan.json"
        with storage.migration(db_path, db_path.parent / "backups" / "before-selection") as conn:
            counts, decisions = apply_phase_c_decisions(conn)
            plan = build_phase_c_plan(conn, decisions)
            staged.touch(mode=0o600, exist_ok=False)
            with staged.open("w", encoding="utf-8") as handle:
                json.dump(plan, handle, indent=2, sort_keys=True)
                handle.write("\n")
                handle.flush()
                os.fsync(handle.fileno())
            if json.loads(storage.private_file(staged).read_text(encoding="utf-8")) != plan:
                raise ValueError("Private plan readback failed")
        os.link(staged, target)
        storage.sync_dir(directory)
    storage.private_file(target)
    print(json.dumps({"status": "PASS", **counts, "private_export": True}, sort_keys=True))
    return 0


def dispatch(argv: list[str], *, db_path: Path) -> int | None:
    if argv and argv[0] == "database-timeline":
        from . import database_timeline
        return database_timeline.dispatch(argv[1:], db_path)
    if not argv or argv[0] not in {"database-inventory-reconcile", "database-inventory-select"}:
        return None
    if argv[0] == "database-inventory-select":
        parser = argparse.ArgumentParser(prog="megavault.py database-inventory-select")
        parser.add_argument("--output", type=Path, help="new .json file in a private directory outside Git")
        args = parser.parse_args(argv[1:])
        try:
            return selection_command(db_path, args.output)
        except (ValueError, OSError, RuntimeError, sqlite3.Error):
            print(json.dumps({"status": "BLOCKED", "reason": "private_selection_failed"}))
            return 1
    parser = argparse.ArgumentParser(
        prog="megavault.py database-inventory-reconcile",
        description="Refresh declared files and resume Fedora system-disk discovery after --fedora. "
                    "The legacy repository-only scan remains available before activation. "
                    "See ai/DATABASE_TIMELINE.txt for coverage and private query contracts.",
    )
    parser.add_argument("--fedora", dest="volumes", action="store_true", help="enable system-disk-only sweeps on the existing timer")
    parser.add_argument("--complete", action="store_true", help="finish each Fedora system volume once in the foreground")
    parser.add_argument("--root", action="append", default=[])
    parser.add_argument("--host-id", default="H0001")
    parser.add_argument("--check-integrity", action="store_true",
                        help="run bounded read-only quick_check for present sources")
    args = parser.parse_args(argv[1:])
    if args.complete and not args.volumes:
        parser.error("--complete requires --fedora")
    if args.volumes and (args.root or args.host_id != "H0001" or args.check_integrity):
        parser.error("volume discovery is local and header-only")
    return reconcile_command(db_path, args.root, args.host_id, check_integrity=args.check_integrity,
                             volumes=args.volumes, complete=args.complete)
