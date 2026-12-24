#!/usr/bin/env python3
"""Minimal MegaVault validator, lookup, and incident tagging tool."""

from __future__ import annotations

import argparse
import hashlib
import os
import platform
import re
import secrets
import sqlite3
import subprocess
import sys
import tempfile
from pathlib import Path

from ai import installation
from ai.sqlite_schema_utils import execute_statements
from ai.prompt_id_schema import ensure_prompt_id_schema

from ai.incident_tags import (
    CANONICAL_TAG_RE, DEFAULT_CANONICAL_TAGS, DEFAULT_TAG_ALIASES,
    TagConflictError, TagNotFoundError, normalize_tag_name,
    normalize_canonical_tag_name, resolve_tag, create_tag,
    resolve_or_create_tag, ensure_default_incident_taxonomy, add_tag_alias,
    link_incident_tag, search_incidents_by_tags, split_legacy_tag_tokens,
    create_incident,
)


ROOT = Path(__file__).resolve().parents[1]
DB = ROOT / "megavault.sqlite"
PROTOCOL = ROOT / "ai" / "META_INFRASTRUCTURE.md"
SCHEMA_VERSION = 18
ROOT_ALLOWLIST = {
    "README.md",
    "LICENSE",
    "project-capsule.yaml",
    "NV.txt",
    "AGENTS.md",
    ".agents",
    ".codex",
    ".git",
    ".github",
    ".megavault",
    ".gitignore",
    "ai",
    "legacy",
    "megavault.py",
    "megavault.sqlite",
    "tests",
    "tools",
}
ALLOWED_TRACKED_MARKDOWN = {
    "README.md", "AGENTS.md", "ai/META_INFRASTRUCTURE.md", "ai/PN_PROTOCOL.md",
    "ai/MEGAVAULT_PROTOCOL.md", "ai/GLOBAL_INDEX.md", "ai/PRIVATE_STORAGE.md",
    "ai/PROJECT_POLICY.md",
}
TRACKED_FORBIDDEN_PREFIXES = (
    ".agents/",
    ".codex/",
    "human/",
    "docs/",
    "dev/",
    "backups/",
    "secrets/",
    "private/",
    "projects/",
    "ai/archive/",
    "ai/global/",
    "ai/projects/",
    "ai/reports/",
)
TRACKED_FORBIDDEN_FILES = {
    "codex_global_timeline.md",
    "codex_global_timeline_ai.md",
    "codex_global_timeline.sqlite",
    "build_codex_global_timeline.py",
    "protocol_lint.py",
}
REQUIRED_PROTOCOL_FAMILIES = {
    "minimal_mv22_contract": (
        "VERSION=71",
        "STATUS=SOLE_CROSS_PROJECT_AUTHORITY",
        "## I nove principi MV2.0, aggiornati per MV2.2",
        "1. **Richiesta naturale.**",
        "2. **Un risultato, minimo lavoro.**",
        "3. **Nessun coordinamento manuale.**",
        "4. **Dati, privacy e consenso.**",
        "5. **Stato reale, non dichiarazioni.**",
        "6. **Concorrenza Git sicura.**",
        "7. **Validazione proporzionata.**",
        "8. **Specialisti quando servono.**",
        "9. **Lo storico informa, non comanda.**",
    ),
    "cross_project_scope": ("scope_preflight=megavault.py_project-scope",),
    "runtime_boundaries": (
        "## Protocol resolution",
        "## Cross-project repository scope",
        "## Git single writer and durable tasks",
        "## Project NV (cross-project)",
        "## Python",
        "## Sicurezza tecnica e affidabilità",
        "## Stop conditions",
        "retired_orchestrators=C2|C3",
    ),
}

SECRET_PATTERNS = (
    ("private_key", re.compile(r"-----BEGIN (?:RSA |OPENSSH |EC |DSA )?PRIVATE KEY-----")),
    ("github_token", re.compile(r"gh[pousr]_[A-Za-z0-9_]{36,}")),
    ("openai_key", re.compile(r"sk-[A-Za-z0-9]{20,}")),
    ("slack_token", re.compile(r"xox[baprs]-[A-Za-z0-9-]{20,}")),
    ("telegram_token", re.compile(r"\b[0-9]{8,10}:[A-Za-z0-9_-]{35,}\b")),
)






class MegaVaultConnection(sqlite3.Connection):
    """SQLite connection with a defensive finalizer for short-lived CLI reads."""

    def __del__(self) -> None:
        try:
            self.close()
        except Exception:
            pass


def connect(path: Path | str | None = None) -> sqlite3.Connection:
    conn = sqlite3.connect(path or DB, factory=MegaVaultConnection)
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


PROMPT_ID_MIN = 100_000
PROMPT_ID_SPACE = 900_000
PROMPT_ID_STATUSES = ("allocated", "materialized", "used", "cancelled")
PROMPT_ID_REQUEST_ID_RE = re.compile(r"[A-Za-z0-9._-]{1,180}\Z")




def prompt_id_show_command(prompt_id: int) -> int:
    """Read-through compatibility; MegaVault never allocates or mutates IDs."""
    import json
    try:
        path = installation.input_path("c3_db")
        conn = sqlite3.connect(path.resolve().as_uri() + '?mode=ro', uri=True)
        conn.row_factory = sqlite3.Row
        try:
            row = conn.execute('SELECT * FROM prompt_id_registry WHERE prompt_id=?', (prompt_id,)).fetchone()
            if row is None:
                raise ValueError('prompt_id_not_found')
            print(json.dumps(dict(row), sort_keys=True))
        finally:
            conn.close()
    except (sqlite3.Error, ValueError) as exc:
        print('PROMPT_ID_READ=FAIL ' + str(exc), file=sys.stderr)
        return 2
    return 0


def table_columns(conn: sqlite3.Connection, table: str) -> dict[str, sqlite3.Row | tuple]:
    return {row[1]: row for row in conn.execute(f"PRAGMA table_info({table})")}


def table_exists(conn: sqlite3.Connection, table: str) -> bool:
    return (
        conn.execute(
            "select 1 from sqlite_master where type in ('table','view') and name=?",
            (table,),
        ).fetchone()
        is not None
    )


def ensure_column(
    conn: sqlite3.Connection, table: str, column: str, definition: str
) -> bool:
    if column in table_columns(conn, table):
        return False
    conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {definition}")
    return True


def incident_id_is_integer(conn: sqlite3.Connection) -> bool:
    columns = table_columns(conn, "incidents")
    column = columns.get("incident_id")
    return bool(column and column[5] == 1 and "INTEGER" in str(column[2]).upper())


























def create_incident_tables(conn: sqlite3.Connection) -> None:
    execute_statements(
        conn,
        """
        CREATE TABLE IF NOT EXISTS incidents (
          incident_id INTEGER PRIMARY KEY AUTOINCREMENT,
          legacy_incident_key TEXT UNIQUE,
          project_id INTEGER REFERENCES projects(project_id) ON UPDATE CASCADE ON DELETE SET NULL,
          title TEXT NOT NULL,
          first_seen_utc TEXT,
          last_seen_utc TEXT,
          legacy_occurrence_note TEXT,
          severity TEXT,
          status TEXT NOT NULL,
          root_cause TEXT,
          resolution_summary TEXT,
          systems TEXT,
          alerts TEXT,
          prompt_refs TEXT,
          commit_refs TEXT,
          notes TEXT,
          source_ref TEXT
        );
        CREATE TABLE IF NOT EXISTS incident_events (
          incident_event_id INTEGER PRIMARY KEY AUTOINCREMENT,
          incident_id INTEGER NOT NULL REFERENCES incidents(incident_id) ON UPDATE CASCADE ON DELETE CASCADE,
          event_time_utc TEXT NOT NULL,
          severity TEXT,
          status TEXT,
          source TEXT,
          detail TEXT
        );
        CREATE TABLE IF NOT EXISTS tags (
          tag_id INTEGER PRIMARY KEY AUTOINCREMENT,
          name TEXT NOT NULL COLLATE NOCASE UNIQUE,
          description TEXT,
          created_at_utc TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE IF NOT EXISTS tag_aliases (
          alias TEXT PRIMARY KEY COLLATE NOCASE,
          tag_id INTEGER NOT NULL REFERENCES tags(tag_id) ON UPDATE CASCADE ON DELETE CASCADE
        );
        CREATE TABLE IF NOT EXISTS incident_tags (
          incident_id INTEGER NOT NULL REFERENCES incidents(incident_id) ON UPDATE CASCADE ON DELETE CASCADE,
          tag_id INTEGER NOT NULL REFERENCES tags(tag_id) ON UPDATE CASCADE ON DELETE RESTRICT,
          PRIMARY KEY (incident_id, tag_id)
        );
        CREATE INDEX IF NOT EXISTS idx_incidents_project ON incidents(project_id);
        CREATE INDEX IF NOT EXISTS idx_incidents_status ON incidents(status);
        CREATE INDEX IF NOT EXISTS idx_incidents_seen ON incidents(last_seen_utc, first_seen_utc);
        CREATE INDEX IF NOT EXISTS idx_incident_events_incident ON incident_events(incident_id);
        CREATE INDEX IF NOT EXISTS idx_tag_aliases_tag ON tag_aliases(tag_id);
        CREATE INDEX IF NOT EXISTS idx_incident_tags_tag_incident ON incident_tags(tag_id, incident_id);
        """
    )


def migrate_incident_schema(conn: sqlite3.Connection) -> bool:
    migrated = False
    create_incident_tables(conn)
    if not incident_id_is_integer(conn):
        execute_statements(
            conn,
            """
            DROP TABLE IF EXISTS incident_tags;
            DROP TABLE IF EXISTS tag_aliases;
            DROP TABLE IF EXISTS tags;
            CREATE TABLE incidents_new (
              incident_id INTEGER PRIMARY KEY AUTOINCREMENT,
              legacy_incident_key TEXT UNIQUE,
              project_id INTEGER REFERENCES projects(project_id) ON UPDATE CASCADE ON DELETE SET NULL,
              title TEXT NOT NULL,
              first_seen_utc TEXT,
              last_seen_utc TEXT,
              legacy_occurrence_note TEXT,
              severity TEXT,
              status TEXT NOT NULL,
              root_cause TEXT,
              resolution_summary TEXT,
              systems TEXT,
              alerts TEXT,
              prompt_refs TEXT,
              commit_refs TEXT,
              notes TEXT,
              source_ref TEXT
            );
            """
        )
        conn.execute(
            """
            insert into incidents_new(
                legacy_incident_key, project_id, title, first_seen_utc, last_seen_utc,
                legacy_occurrence_note, severity, status, root_cause,
                resolution_summary, systems, alerts, prompt_refs, commit_refs,
                notes, source_ref
            )
            select incident_id, project_id, title, first_seen_utc, last_seen_utc,
                   occurrence_count, severity, status, root_cause,
                   resolution_summary, systems, alerts, prompt_refs, commit_refs,
                   notes, source_ref
            from incidents
            order by incident_id
            """
        )
        execute_statements(
            conn,
            """
            ALTER TABLE incidents RENAME TO incidents_legacy;
            ALTER TABLE incidents_new RENAME TO incidents;
            CREATE TABLE incident_events_new (
              incident_event_id INTEGER PRIMARY KEY AUTOINCREMENT,
              incident_id INTEGER NOT NULL REFERENCES incidents(incident_id) ON UPDATE CASCADE ON DELETE CASCADE,
              event_time_utc TEXT NOT NULL,
              severity TEXT,
              status TEXT,
              source TEXT,
              detail TEXT
            );
            """
        )
        old_event_count = conn.execute("select count(*) from incident_events").fetchone()[0]
        conn.execute(
            """
            insert into incident_events_new(
                incident_event_id, incident_id, event_time_utc, severity, status, source, detail
            )
            select e.incident_event_id, n.incident_id, e.event_time_utc,
                   e.severity, e.status, e.source, e.detail
            from incident_events e
            join incidents n on n.legacy_incident_key=e.incident_id
            order by e.incident_event_id
            """
        )
        new_event_count = conn.execute("select count(*) from incident_events_new").fetchone()[0]
        if new_event_count != old_event_count:
            raise RuntimeError(
                f"incident event migration mismatch: old={old_event_count} new={new_event_count}"
            )
        execute_statements(
            conn,
            """
            DROP TABLE incident_events;
            DROP TABLE incidents_legacy;
            ALTER TABLE incident_events_new RENAME TO incident_events;
            """
        )
        migrated = True
    create_incident_tables(conn)
    ensure_default_incident_taxonomy(conn)
    backfilled = backfill_legacy_incident_tags(conn)
    conn.execute(
        "insert or replace into schema_meta(key, value) values ('schema_version', ?)",
        (str(SCHEMA_VERSION),),
    )
    return migrated or backfilled


def backfill_legacy_incident_tags(conn: sqlite3.Connection) -> bool:
    changed = False
    for incident_id, systems, alerts in conn.execute(
        """
        select incident_id, systems, alerts
        from incidents
        where legacy_incident_key is not null
        order by incident_id
        """
    ).fetchall():
        for token in split_legacy_tag_tokens(systems) + split_legacy_tag_tokens(alerts):
            resolved = resolve_tag(conn, token)
            if resolved:
                tag_id = resolved[0]
            else:
                try:
                    tag_id, _ = create_tag(
                        conn, token, "deterministic import from legacy incident fields"
                    )
                except ValueError:
                    continue
            before = conn.total_changes
            conn.execute(
                "insert or ignore into incident_tags(incident_id, tag_id) values (?, ?)",
                (incident_id, tag_id),
            )
            changed = changed or conn.total_changes > before
    return changed


def normalize_remote_url(value: str | None) -> str | None:
    if not value:
        return None
    value = value.strip()
    if value.startswith("remote:"):
        value = value.removeprefix("remote:")
    if value.endswith(".git"):
        value = value[:-4]
    return value or None


def git_value(path: str, *args: str) -> str | None:
    proc = subprocess.run(
        ["git", "-C", path, *args],
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        check=False,
    )
    value = proc.stdout.strip()
    if proc.returncode != 0:
        return None
    return value or None


def repository_runtime_parts(location: str) -> tuple[str | None, str | None]:
    raw = location.removeprefix("remote:")
    if raw.startswith("ubuntu@"):
        _, _, path = raw.partition(":")
        return "H0002", path or None
    if location.startswith("Windows:"):
        return "H0003", location.removeprefix("Windows:") or None
    return None, None


def infer_repository_kind(kind: str, location: str) -> str:
    if kind == "local":
        return "local_worktree"
    if kind == "legacy" or location.startswith("legacy:"):
        return "legacy"
    if location.startswith("remote:http"):
        return "remote_repository"
    if location.startswith("Windows:"):
        return "remote_host"
    if kind == "remote" or location.startswith("remote:"):
        return "runtime"
    return kind


def refresh_repository_index_rows(conn: sqlite3.Connection) -> bool:
    changed = False
    self_project = conn.execute(
        "select project_id from projects where slug='megavault'"
    ).fetchone()
    self_project_id = self_project[0] if self_project else None
    rows = conn.execute(
        """
        select repository_id, project_id, location, kind, branch, head, status, canonical,
               repository_kind, host_id, worktree_path, remote_url, runtime_path
        from repositories
        order by repository_id
        """
    ).fetchall()
    for row in rows:
        (
            repository_id,
            project_id,
            location,
            kind,
            branch,
            head,
            status,
            canonical,
            current_repository_kind,
            current_host_id,
            current_worktree_path,
            current_remote_url,
            current_runtime_path,
        ) = row
        repository_kind = infer_repository_kind(kind, location)
        host_id = current_host_id
        worktree_path = current_worktree_path
        remote_url = current_remote_url
        runtime_path = current_runtime_path
        next_branch = branch
        next_head = head

        if repository_kind == "local_worktree":
            host_id = "H0001"
            worktree_path = location
            path = Path(location)
            # The tracked database cannot store its own final commit hash,
            # including when its recorded checkout is absent on this host.
            if canonical and project_id == self_project_id:
                next_head = None
            if (path / ".git").exists():
                next_branch = git_value(location, "branch", "--show-current") or branch
                if not (canonical and project_id == self_project_id):
                    next_head = git_value(location, "rev-parse", "HEAD") or head
                remote_url = normalize_remote_url(
                    git_value(location, "remote", "get-url", "origin")
                )
            if path.exists() and not status:
                status = "present"
        elif repository_kind == "remote_repository":
            remote_url = normalize_remote_url(location)
        elif repository_kind in {"runtime", "remote_host"}:
            parsed_host_id, parsed_runtime_path = repository_runtime_parts(location)
            host_id = parsed_host_id or host_id
            runtime_path = parsed_runtime_path or runtime_path
        elif repository_kind == "legacy":
            worktree_path = None
            legacy_path = Path(location.removeprefix("legacy:"))
            if not legacy_path.exists():
                canonical = 0

        values = (
            repository_kind,
            host_id,
            worktree_path,
            remote_url,
            runtime_path,
            next_branch,
            next_head,
            canonical,
            repository_id,
        )
        before = conn.total_changes
        conn.execute(
            """
            update repositories
            set repository_kind=?,
                host_id=?,
                worktree_path=?,
                remote_url=?,
                runtime_path=?,
                branch=?,
                head=?,
                canonical=?
            where repository_id=?
              and (
                repository_kind is not ? or host_id is not ? or
                worktree_path is not ? or remote_url is not ? or
                runtime_path is not ? or branch is not ? or head is not ? or
                canonical is not ?
              )
            """,
            (*values[:-1], repository_id, *values[:-1]),
        )
        changed = changed or conn.total_changes > before
    return changed


def normalized_sql(value: str | None) -> str:
    return " ".join((value or "").split())


def ensure_view(conn: sqlite3.Connection, name: str, view_sql: str) -> None:
    current = conn.execute(
        """
        select sql
        from sqlite_master
        where type='view' and name=?
        """,
        (name,),
    ).fetchone()
    if current and normalized_sql(current[0]) == normalized_sql(view_sql):
        return
    conn.execute(f"DROP VIEW IF EXISTS {name}")
    conn.execute(view_sql)


def ensure_codex_project_index_view(conn: sqlite3.Connection) -> None:
    view_sql = """
        CREATE VIEW codex_project_index AS
        WITH
        worktree AS (
          SELECT *
          FROM (
            SELECT
              r.project_id,
              r.repository_kind,
              h.name AS host_name,
              r.worktree_path,
              r.remote_url,
              r.branch,
              r.head,
              r.status,
              row_number() OVER (
                PARTITION BY r.project_id
                ORDER BY r.canonical DESC, r.repository_id
              ) AS rn
            FROM repositories r
            LEFT JOIN hosts h ON h.host_id=r.host_id
            WHERE r.repository_kind='local_worktree'
              AND r.worktree_path IS NOT NULL
          )
          WHERE rn=1
        ),
        remote_repo AS (
          SELECT *
          FROM (
            SELECT
              r.project_id,
              r.repository_kind,
              r.remote_url,
              r.branch,
              r.head,
              r.status,
              row_number() OVER (
                PARTITION BY r.project_id
                ORDER BY r.canonical DESC, r.repository_id
              ) AS rn
            FROM repositories r
            WHERE r.remote_url IS NOT NULL
          )
          WHERE rn=1
        ),
        runtime_repo AS (
          SELECT *
          FROM (
            SELECT
              r.project_id,
              r.repository_kind,
              h.name AS host_name,
              r.runtime_path,
              r.branch,
              r.status,
              row_number() OVER (
                PARTITION BY r.project_id
                ORDER BY r.canonical DESC, r.repository_id
              ) AS rn
            FROM repositories r
            LEFT JOIN hosts h ON h.host_id=r.host_id
            WHERE r.repository_kind IN ('runtime', 'remote_host')
          )
          WHERE rn=1
        ),
        runtime_service AS (
          SELECT *
          FROM (
            SELECT
              s.project_id,
              h.name AS host_name,
              s.runtime_path,
              row_number() OVER (
                PARTITION BY s.project_id
                ORDER BY
                  CASE WHEN s.state LIKE '%removed%' OR s.state LIKE '%not-found%' THEN 1 ELSE 0 END,
                  CASE WHEN h.kind='remote_server' THEN 0 ELSE 1 END,
                  s.service_id
              ) AS rn
            FROM services s
            LEFT JOIN hosts h ON h.host_id=s.host_id
            WHERE s.project_id IS NOT NULL
              AND s.runtime_path IS NOT NULL
          )
          WHERE rn=1
        ),
        legacy_project AS (
          SELECT DISTINCT project_id
          FROM repositories
          WHERE repository_kind='legacy'
        )
        SELECT
          p.project_id,
          p.slug,
          p.status AS legacy_status,
          p.maintenance_status,
          CASE
            WHEN p.archived=1 THEN 'ARCHIVED'
            WHEN worktree.worktree_path IS NOT NULL THEN 'LOCAL'
            WHEN runtime_service.runtime_path IS NOT NULL
              OR runtime_repo.host_name IS NOT NULL
              OR runtime_repo.runtime_path IS NOT NULL
              OR remote_repo.remote_url IS NOT NULL
              THEN 'REMOTE_ONLY'
            WHEN legacy_project.project_id IS NOT NULL THEN 'MISSING'
            ELSE 'MISSING'
          END AS project_status,
          p.archived,
          COALESCE(worktree.host_name, runtime_service.host_name, runtime_repo.host_name) AS canonical_host,
          worktree.worktree_path AS canonical_worktree,
          COALESCE(worktree.repository_kind, remote_repo.repository_kind, runtime_repo.repository_kind, 'legacy') AS repository_kind,
          COALESCE(worktree.branch, remote_repo.branch, runtime_repo.branch) AS canonical_branch,
          COALESCE(remote_repo.remote_url, worktree.remote_url) AS remote_url,
          COALESCE(worktree.head, remote_repo.head) AS head,
          COALESCE(worktree.status, remote_repo.status, runtime_repo.status) AS repository_status,
          COALESCE(runtime_service.host_name, runtime_repo.host_name) AS runtime_host,
          COALESCE(runtime_service.runtime_path, runtime_repo.runtime_path) AS runtime_path
        FROM projects p
        LEFT JOIN worktree ON worktree.project_id=p.project_id
        LEFT JOIN remote_repo ON remote_repo.project_id=p.project_id
        LEFT JOIN runtime_repo ON runtime_repo.project_id=p.project_id
        LEFT JOIN runtime_service ON runtime_service.project_id=p.project_id
        LEFT JOIN legacy_project ON legacy_project.project_id=p.project_id
        """
    current = conn.execute(
        """
        select sql
        from sqlite_master
        where type='view' and name='codex_project_index'
        """
    ).fetchone()
    if current and normalized_sql(current[0]) == normalized_sql(view_sql):
        return
    for dependent_view in (
        "codex_work_queue",
        "codex_remote_projects",
        "codex_missing_projects",
        "codex_archived_projects",
    ):
        conn.execute(f"DROP VIEW IF EXISTS {dependent_view}")
    ensure_view(conn, "codex_project_index", view_sql)


def ensure_codex_retrieval_views(conn: sqlite3.Connection) -> None:
    operational_fields = """
          project_id,
          slug,
          legacy_status,
          maintenance_status,
          project_status,
          canonical_host,
          canonical_worktree,
          runtime_host,
          runtime_path,
          canonical_branch,
          remote_url
    """
    ensure_view(
        conn,
        "codex_work_queue",
        f"""
        CREATE VIEW codex_work_queue AS
        SELECT
{operational_fields}
        FROM codex_project_index
        WHERE maintenance_status='maintained'
          AND project_status IN ('LOCAL', 'REMOTE_ONLY')
        ORDER BY project_id
        """,
    )
    ensure_view(
        conn,
        "codex_remote_projects",
        f"""
        CREATE VIEW codex_remote_projects AS
        SELECT
{operational_fields}
        FROM codex_project_index
        WHERE maintenance_status='maintained'
          AND project_status='REMOTE_ONLY'
        ORDER BY project_id
        """,
    )
    ensure_view(
        conn,
        "codex_missing_projects",
        """
        CREATE VIEW codex_missing_projects AS
        SELECT
          project_id,
          slug,
          project_status
        FROM codex_project_index
        WHERE project_status='MISSING'
        ORDER BY project_id
        """,
    )
    ensure_view(
        conn,
        "codex_archived_projects",
        """
        CREATE VIEW codex_archived_projects AS
        SELECT
          project_id,
          slug,
          project_status
        FROM codex_project_index
        WHERE project_status='ARCHIVED'
        ORDER BY project_id
        """,
    )


def required_context(conn):
    """The owner decides which projects require both kinds of context."""
    return [row['project_id'] for row in installation.rows(conn, 'private_required_context')]


def ensure_project_context_schema(conn: sqlite3.Connection) -> bool:
    changed = False
    before = conn.total_changes
    execute_statements(
        conn,
        """
        CREATE TABLE IF NOT EXISTS project_components (
          component_id INTEGER PRIMARY KEY AUTOINCREMENT,
          project_id INTEGER NOT NULL REFERENCES projects(project_id) ON UPDATE CASCADE ON DELETE RESTRICT,
          component TEXT NOT NULL,
          type TEXT NOT NULL,
          path TEXT NOT NULL,
          purpose TEXT NOT NULL,
          UNIQUE(project_id, component)
        );
        CREATE INDEX IF NOT EXISTS idx_project_components_project
          ON project_components(project_id, type, component);
        CREATE TABLE IF NOT EXISTS project_operations (
          operation_id INTEGER PRIMARY KEY AUTOINCREMENT,
          project_id INTEGER NOT NULL REFERENCES projects(project_id) ON UPDATE CASCADE ON DELETE RESTRICT,
          operation TEXT NOT NULL,
          command TEXT NOT NULL,
          scope TEXT NOT NULL,
          host TEXT,
          workdir TEXT,
          risk_level TEXT NOT NULL CHECK(risk_level IN ('low', 'medium', 'high')),
          notes TEXT,
          UNIQUE(project_id, operation)
        );
        CREATE INDEX IF NOT EXISTS idx_project_operations_project
          ON project_operations(project_id, risk_level, operation);
        """
    )
    changed = changed or conn.total_changes > before
    operation_inventory_filter = (
        "AND coalesce(po.source_kind,'manual')='manual'"
        if "source_kind" in table_columns(conn, "project_operations") else ""
    )
    operation_title = "(coalesce(nullif(display_title,''),operation) || ' — ' || operation)" if "display_title" in table_columns(conn, "project_operations") else "operation"
    ensure_view(
        conn,
        "codex_project_context",
        f"""
        CREATE VIEW codex_project_context AS
        SELECT
          i.project_id,
          i.slug,
          i.project_status,
          i.canonical_host,
          i.canonical_worktree,
          i.runtime_host,
          i.runtime_path,
          i.canonical_branch,
          i.remote_url,
          coalesce((
            SELECT group_concat(component_line, '|')
            FROM (
              SELECT component || ':' || type || ':' || path || ':' || purpose AS component_line
              FROM project_components pc
              WHERE pc.project_id=i.project_id
              ORDER BY component
            )
          ), '') AS components,
          coalesce((
            SELECT group_concat(operation_line, '|')
            FROM (
              SELECT {operation_title} || ':' || risk_level || ':' || coalesce(host, '') || ':' ||
                     coalesce(workdir, '') || ':' || command || ':' || scope ||
                     CASE WHEN notes IS NULL OR notes='' THEN '' ELSE ':' || notes END AS operation_line
              FROM project_operations po
              WHERE po.project_id=i.project_id
                {operation_inventory_filter}
              ORDER BY operation
            )
          ), '') AS operations
        FROM codex_project_index i
        """
    )
    current_version = conn.execute(
        "select value from schema_meta where key='schema_version'"
    ).fetchone()
    if not current_version or current_version[0] != str(SCHEMA_VERSION):
        conn.execute(
            "insert or replace into schema_meta(key, value) values ('schema_version', ?)",
            (str(SCHEMA_VERSION),),
        )
        changed = True
    return changed


def migrate_project_index_schema(conn: sqlite3.Connection) -> bool:
    changed = False
    if not table_exists(conn, "repositories"):
        return False
    if "maintenance_status" not in table_columns(conn, "projects"):
        conn.execute(
            "ALTER TABLE projects ADD COLUMN maintenance_status TEXT NOT NULL DEFAULT 'unknown' "
            "CHECK(maintenance_status IN ('maintained','not_maintained','archived','unknown'))"
        )
        changed = True
    before = conn.total_changes
    conn.execute("UPDATE projects SET maintenance_status='archived' WHERE archived=1 AND maintenance_status<>'archived'")
    conn.execute(
        """UPDATE projects SET maintenance_status='not_maintained'
           WHERE archived=0 AND maintenance_status='unknown'
             AND (lower(status)='obsolete' OR lower(status) LIKE 'retired%' OR lower(status) LIKE 'legacy%'
                  OR lower(status)='superseded')"""
    )
    conn.execute(
        """UPDATE projects SET maintenance_status='maintained'
           WHERE archived=0 AND maintenance_status='unknown'
             AND (lower(status)='active' OR lower(status) LIKE 'active+%'
                  OR lower(status) LIKE 'active_%' OR lower(status)='installed'
                  OR lower(status) LIKE 'installed+%')"""
    )
    changed = changed or conn.total_changes > before
    changed = ensure_column(conn, "repositories", "repository_kind", "TEXT") or changed
    changed = ensure_column(
        conn,
        "repositories",
        "host_id",
        "TEXT REFERENCES hosts(host_id) ON UPDATE CASCADE ON DELETE SET NULL",
    ) or changed
    changed = ensure_column(conn, "repositories", "worktree_path", "TEXT") or changed
    changed = ensure_column(conn, "repositories", "remote_url", "TEXT") or changed
    changed = ensure_column(conn, "repositories", "runtime_path", "TEXT") or changed
    changed = refresh_repository_index_rows(conn) or changed
    execute_statements(
        conn,
        """
        CREATE INDEX IF NOT EXISTS idx_repositories_project_kind
          ON repositories(project_id, repository_kind, canonical, repository_id);
        CREATE UNIQUE INDEX IF NOT EXISTS idx_repositories_one_canonical_worktree
          ON repositories(project_id)
          WHERE repository_kind='local_worktree' AND canonical=1;
        """
    )
    ensure_codex_project_index_view(conn)
    ensure_codex_retrieval_views(conn)
    for project_id, classification in conn.execute(
        """
        WITH project_classification AS (
          SELECT
            p.project_id,
            CASE
              WHEN EXISTS (
                SELECT 1
                FROM repositories local_repo
                WHERE local_repo.project_id=p.project_id
                  AND local_repo.repository_kind='local_worktree'
                  AND local_repo.canonical=1
                  AND local_repo.worktree_path IS NOT NULL
              ) THEN 'LOCAL'
              WHEN EXISTS (
                SELECT 1
                FROM repositories remote_repo
                WHERE remote_repo.project_id=p.project_id
                  AND remote_repo.repository_kind IN ('runtime', 'remote_host', 'remote_repository')
                  AND (
                    remote_repo.host_id IS NOT NULL
                    OR remote_repo.runtime_path IS NOT NULL
                    OR remote_repo.remote_url IS NOT NULL
                  )
              )
              OR EXISTS (
                SELECT 1
                FROM services service
                WHERE service.project_id=p.project_id
                  AND service.runtime_path IS NOT NULL
              ) THEN 'REMOTE_ONLY'
              ELSE 'MISSING'
            END AS classification
          FROM projects p
          WHERE p.archived=0
        )
        SELECT project_id, classification
        FROM project_classification
        WHERE classification<>'LOCAL'
        ORDER BY project_id
        """
    ).fetchall():
        before = conn.total_changes
        conn.execute(
            "update projects set status=? where project_id=? and status is not ?",
            (classification, project_id, classification),
        )
        changed = changed or conn.total_changes > before
        before = conn.total_changes
        conn.execute(
            """
            update repositories
            set status=?
            where project_id=?
              and repository_kind<>'local_worktree'
              and status is not ?
            """,
            (classification, project_id, classification),
        )
        changed = changed or conn.total_changes > before
    before = conn.total_changes
    conn.execute(
        "update projects set status='active' where project_id in (select project_id from projects where slug='megavault' and archived=0) and status<>'active'"
    )
    changed = changed or conn.total_changes > before
    before = conn.total_changes
    conn.execute(
        "update repositories set status='active' where project_id in (select project_id from projects where slug='megavault' and archived=0) and status<>'active'"
    )
    changed = changed or conn.total_changes > before
    current_version = conn.execute(
        "select value from schema_meta where key='schema_version'"
    ).fetchone()
    if not current_version or int(current_version[0]) < 7:
        conn.execute(
            "insert or replace into schema_meta(key, value) values ('schema_version', '7')"
        )
        changed = True
    return changed


def git_tracked() -> list[str]:
    git_dir = ROOT / ".git"
    if not git_dir.exists():
        return []

    proc = subprocess.run(
        ["git", "-C", str(ROOT), "ls-files"],
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=True,
    )
    return [line for line in proc.stdout.splitlines() if line]


def protocol_semantic_errors(raw: str | None = None) -> list[str]:
    errors: list[str] = []
    if raw is None:
        if not PROTOCOL.exists():
            return ["protocol_semantic_missing:file"]
        raw = PROTOCOL.read_text(encoding="utf-8")

    version_match = re.search(r"(?m)^VERSION=(\d+)$", raw)
    if not version_match or int(version_match.group(1)) < 70:
        errors.append("protocol_semantic_missing:version_at_least_70")

    for family, snippets in REQUIRED_PROTOCOL_FAMILIES.items():
        for snippet in snippets:
            if snippet not in raw:
                errors.append(f"protocol_semantic_missing:{family}:{snippet}")
    return errors


def policy_consistency_errors(
    ph_raw: str | None = None,
    shared_raw: str | None = None,
    specialist_raw: str | None = None,
    index_raw: str | None = None,
) -> list[str]:
    """Check active policy ownership, stale routing, and conflicting PH defaults.

    Inputs can be supplied explicitly to test prospective changes without files.
    Historical records and archived protocols are deliberately not scanned.
    """
    sources = {
        "PH": (ROOT / "ai" / "PROJECT_POLICY.md", ph_raw),
        "GLOBAL": (ROOT / "ai" / "META_INFRASTRUCTURE.md", shared_raw),
        "SPECIALIST": (ROOT / "ai" / "MEGAVAULT_PROTOCOL.md", specialist_raw),
        "INDEX": (ROOT / "ai" / "GLOBAL_INDEX.md", index_raw),
    }
    docs: dict[str, str] = {}
    errors: list[str] = []
    for name, (path, provided) in sources.items():
        if provided is not None:
            docs[name] = provided
        elif path.is_file():
            docs[name] = path.read_text(encoding="utf-8")
        else:
            errors.append(f"policy_consistency:missing_file:{name}")
    if errors:
        return errors

    ph, shared = docs["PH"], docs["GLOBAL"]
    specialist, index = docs["SPECIALIST"], docs["INDEX"]
    expected_fallback = (
        "GLOBAL_FALLBACK=ai/META_INFRASTRUCTURE.md+"
        "ai/MEGAVAULT_PROTOCOL.md;latest_remote_relevant_sections_only"
    )
    if expected_fallback not in ph:
        errors.append("policy_consistency:PROJECT_fallback_must_be_unpinned")
    if re.search(r"(?m)^GLOBAL_FALLBACK=.*@\d+", ph):
        errors.append("policy_consistency:PROJECT_pinned_global_version")
    if "SOURCE=project_specific_bootstrap" not in ph:
        errors.append("policy_consistency:PROJECT_scope_must_be_specialized")
    if "retired_runtime=C2|C3_frozen_archives" not in ph:
        errors.append("policy_consistency:PROJECT_retired_runtime_guard_missing")
    if "retired_orchestrators=C2|C3" not in shared:
        errors.append("policy_consistency:GLOBAL_retired_orchestrators_missing")
    if "PROJECT_POLICY.md" not in index:
        errors.append("policy_consistency:INDEX_PROJECT_route_missing")
    if "META_INFRASTRUCTURE.md" not in index:
        errors.append("policy_consistency:INDEX_global_route_missing")
    if "ai/PROJECT_POLICY.md" not in specialist:
        errors.append("policy_consistency:SPECIALIST_PROJECT_owner_missing")

    # Retired orchestration may be mentioned as archived; it may not be
    # prescribed as an active runtime or ownership boundary.
    forbidden_active = (
        "authority_lifecycle=C3",
        "authority_prompt_id=C3",
        "single_c3_writer=required",
        "c3_control.py status",
        "c3_inbox.py",
        "c2_executor_start.py",
        "c3-writer.service",
        "C3-only",
    )
    for marker in forbidden_active:
        if marker in shared:
            errors.append(f"policy_consistency:GLOBAL_retired_active:{marker}")

    # Project-specific final-delivery and device notifications have one owner.
    if "Installazione demo completata" in specialist or "Installazione demo completata" in shared:
        errors.append("policy_consistency:GLOBAL_PROJECT_install_message")
    for key in ("DEVICE_NOTIFY", "FINAL_APK_TELEGRAM", "version_goal", "apk_version_gate"):
        if re.search(rf"(?m)^{key}(?::|=)", shared + "\n" + specialist):
            errors.append(f"policy_consistency:GLOBAL_duplicate_PROJECT_key:{key}")

    # Fail closed on shadowed key/value rules within the same PH section.
    section = "HEADER"
    seen: set[str] = set()
    for raw_line in ph.splitlines():
        line = raw_line.strip()
        if re.fullmatch(r"[A-Z][A-Z_0-9]*:", line):
            section, seen = line[:-1], set()
            continue
        match = re.match(r"([A-Za-z][A-Za-z0-9_]*)=", line)
        if not match:
            continue
        key = match.group(1)
        if key in seen:
            errors.append(f"policy_consistency:PROJECT_duplicate_key:{section}:{key}")
        seen.add(key)
    return errors


def secret_scan_errors(paths: list[str]) -> list[str]:
    errors: list[str] = []
    skip_suffixes = {".sqlite", ".pyc"}
    for path_text in paths:
        path = ROOT / path_text
        if path.suffix in skip_suffixes or not path.is_file():
            continue
        try:
            raw = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            raw = path.read_text(encoding="utf-8", errors="ignore")
        for name, pattern in SECRET_PATTERNS:
            if pattern.search(raw):
                errors.append(f"secret_scan:{name}:{path_text}")
    return errors


def schema_errors(conn: sqlite3.Connection) -> list[str]:
    errors: list[str] = []
    required_tables = {
        "projects",
        "project_aliases",
        "repositories",
        "hosts",
        "integrations",
        "services",
        "secret_refs",
        "data_assets",
        "database_inventory",
        "human_id_mappings",
        "inventory_bootstrap_runs",
        "command_catalog_events",
        "command_catalog_revisions",
        "command_authorization_events",
        "command_runs",
        "command_run_events",
        "service_runtime_evidence",
        "service_runtime_transitions",
        "service_unit_relationships",
        "service_resilience_validations",
        "service_runtime_reconciliations",
        "incidents",
        "incident_events",
        "tags",
        "tag_aliases",
        "incident_tags",
        "events",
        "knowledge_notes",
        "project_components",
        "project_operations",
        "prompt_id_registry",
        "prompt_id_events",
        "capsule_repository_policy",
        "capsule_registry",
        "capsule_artifact_status",
        "capsule_criterion_status",
    }
    missing = sorted(table for table in required_tables if not table_exists(conn, table))
    if missing:
        errors.append(f"missing required tables: {missing}")
        return errors
    from ai.capsule_registry import schema_errors as capsule_schema_errors
    errors.extend(capsule_schema_errors(conn))
    inventory_columns = table_columns(conn, "database_inventory")
    required_inventory_columns = {
        "project_id", "project_slug", "repository_id", "repo_identity", "repo_path",
        "host_id", "db_name", "source_path", "classification", "status", "last_seen",
        "canonical", "datasette_expose", "sync_to_oracle", "logical_size_bytes",
        "disk_size_bytes", "wal_size_bytes", "shm_size_bytes", "measurement_at",
        "measurement_source", "datasette_observed", "datasette_observed_at",
        "datasette_source", "integrity_checked_at", "integrity_status",
    }
    missing_inventory_columns = sorted(required_inventory_columns - set(inventory_columns))
    if missing_inventory_columns:
        errors.append(f"database_inventory missing columns: {missing_inventory_columns!r}")
    invalid_inventory = conn.execute(
        """select inventory_id from database_inventory
             where classification not in ('canonical','derived','cache','browser','test','fixture','backup','historical','demo')
                or canonical not in (0,1) or datasette_expose not in (0,1) or sync_to_oracle not in (0,1)"""
    ).fetchall()
    if invalid_inventory:
        errors.append(f"database_inventory invalid rows: {invalid_inventory!r}")
    operation_columns = set(table_columns(conn, "project_operations"))
    required_operation_columns = {
        "source_kind", "source_ref", "execution_allowed", "last_seen", "owner",
        "contract_version", "entrypoint", "argv_json", "input_schema_json",
        "prerequisites_json", "timeout_seconds", "idempotency", "enabled_status",
        "provenance_json", "source_digest", "tombstoned_at",
    }
    missing_operation_columns = sorted(required_operation_columns - operation_columns)
    if missing_operation_columns:
        errors.append(f"project_operations missing inventory columns: {missing_operation_columns!r}")
    service_columns = set(table_columns(conn, "services"))
    required_service_columns = {"source_kind", "last_seen"}
    missing_service_columns = sorted(required_service_columns - service_columns)
    if missing_service_columns:
        errors.append(f"services missing inventory columns: {missing_service_columns!r}")
    invalid_human_ids = conn.execute(
        """select sigla from human_id_mappings
             where sigla<>prefix||cast(number as text)
                or prefix not in ('CR','SD','DB')
                or number<=0
                or status not in ('active','tombstone')
             order by sigla"""
    ).fetchall()
    if invalid_human_ids:
        errors.append(f"invalid human ID mappings: {invalid_human_ids!r}")
    competing_assets = conn.execute(
        """select data_asset_id from data_assets
             where lower(coalesce(name,'')||' '||coalesce(asset_type,'')||' '||coalesce(path,'')||' '||coalesce(notes,'')) like '%sqlite%'
                or lower(coalesce(path,'')) glob '*.db'
                or lower(coalesce(path,'')) glob '*.db3'"""
    ).fetchall()
    if competing_assets:
        errors.append(f"database rows remain in data_assets: {competing_assets!r}")
    competing_components = conn.execute(
        "select component_id from project_components where lower(type) like '%sqlite%'"
    ).fetchall()
    if competing_components:
        errors.append(f"database rows remain in project_components: {competing_components!r}")
    mutable_historical = conn.execute(
        """
        select prompt_id, status, source
        from prompt_id_registry
        where source like 'historical-%'
          and status not in ('allocated', 'used')
        order by prompt_id
        """
    ).fetchall()
    if mutable_historical:
        errors.append(
            f"historical PROMPT_ID reservations must remain terminal (allocated or used): {mutable_historical!r}"
        )

    repository_columns = table_columns(conn, "repositories")
    for column in (
        "repository_kind",
        "host_id",
        "worktree_path",
        "remote_url",
        "runtime_path",
    ):
        if column not in repository_columns:
            errors.append(f"repositories missing operational column: {column}")
    if not table_exists(conn, "codex_project_index"):
        errors.append("missing codex_project_index view")
    else:
        project_count = conn.execute("select count(*) from projects").fetchone()[0]
        view_count = conn.execute("select count(*) from codex_project_index").fetchone()[0]
        if view_count != project_count:
            errors.append(
                f"codex_project_index row count mismatch: projects={project_count} view={view_count}"
            )
        duplicate_view_rows = conn.execute(
            """
            select project_id, count(*)
            from codex_project_index
            group by project_id
            having count(*)<>1
            """
        ).fetchall()
        if duplicate_view_rows:
            errors.append(f"codex_project_index duplicate rows: {duplicate_view_rows!r}")
        invalid_project_statuses = conn.execute(
            """
            select project_id, project_status
            from codex_project_index
            where project_status not in ('LOCAL', 'REMOTE_ONLY', 'MISSING', 'ARCHIVED')
            order by project_id
            """
        ).fetchall()
        if invalid_project_statuses:
            errors.append(f"codex_project_index invalid statuses: {invalid_project_statuses!r}")
        retrieval_view_rules = (
            (
                "codex_work_queue",
                "select count(*) from codex_project_index where maintenance_status='maintained' and project_status in ('LOCAL', 'REMOTE_ONLY')",
                "maintenance_status='maintained' and project_status in ('LOCAL', 'REMOTE_ONLY')",
            ),
            (
                "codex_remote_projects",
                "select count(*) from codex_project_index where maintenance_status='maintained' and project_status='REMOTE_ONLY'",
                "maintenance_status='maintained' and project_status='REMOTE_ONLY'",
            ),
            (
                "codex_missing_projects",
                "select count(*) from codex_project_index where project_status='MISSING'",
                "project_status='MISSING'",
            ),
            (
                "codex_archived_projects",
                "select count(*) from codex_project_index where project_status='ARCHIVED'",
                "project_status='ARCHIVED'",
            ),
        )
        for view_name, expected_sql, status_predicate in retrieval_view_rules:
            if not table_exists(conn, view_name):
                errors.append(f"missing {view_name} view")
                continue
            expected_count = conn.execute(expected_sql).fetchone()[0]
            actual_count = conn.execute(f"select count(*) from {view_name}").fetchone()[0]
            if actual_count != expected_count:
                errors.append(
                    f"{view_name} row count mismatch: expected={expected_count} actual={actual_count}"
                )
            invalid_rows = conn.execute(
                f"""
                select project_id, project_status
                from {view_name}
                where not ({status_predicate})
                order by project_id
                """
            ).fetchall()
            if invalid_rows:
                errors.append(f"{view_name} invalid rows: {invalid_rows!r}")
    if "repository_kind" in repository_columns:
        ambiguous_worktrees = conn.execute(
            """
            select project_id, count(*)
            from repositories
            where repository_kind='local_worktree' and canonical=1
            group by project_id
            having count(*) > 1
            """
        ).fetchall()
        if ambiguous_worktrees:
            errors.append(f"ambiguous canonical worktrees: {ambiguous_worktrees!r}")
    if table_exists(conn, "project_components"):
        # Seed projects are mandatory. Other registered projects, including
        # archived ones, retain their own component history.
        projects_with_components = set()
        invalid_components = 0
        for project_id, *fields in conn.execute(
            """
            select p.project_id, c.component, c.type, c.path, c.purpose
            from project_components c
            left join projects p on p.project_id = c.project_id
            """
        ):
            if not isinstance(project_id, int) or project_id <= 0 or any(
                not isinstance(value, str) or not value.strip() for value in fields
            ):
                invalid_components += 1
                continue
            projects_with_components.add(project_id)
        if invalid_components:
            errors.append(f"project_components invalid project or incomplete data: {invalid_components}")
        for project_id in required_context(conn):
            if project_id not in projects_with_components:
                errors.append(f"project_components missing project_id={project_id}")
    if table_exists(conn, "project_operations"):
        operation_counts = dict(
            conn.execute(
                """
                select project_id, count(*)
                from project_operations
                group by project_id
                """
            ).fetchall()
        )
        for project_id in required_context(conn):
            if operation_counts.get(project_id, 0) == 0:
                errors.append(f"project_operations missing project_id={project_id}")
    if not table_exists(conn, "codex_project_context"):
        errors.append("missing codex_project_context view")
    else:
        context_count = conn.execute("select count(*) from codex_project_context").fetchone()[0]
        project_count = conn.execute("select count(*) from projects").fetchone()[0]
        if context_count != project_count:
            errors.append(
                f"codex_project_context row count mismatch: projects={project_count} view={context_count}"
            )
    if not incident_id_is_integer(conn):
        errors.append("incidents.incident_id must be INTEGER PRIMARY KEY")
    incident_columns = table_columns(conn, "incidents")
    if "occurrence_count" in incident_columns:
        errors.append("incidents.occurrence_count legacy coalescing column must not exist")
    for forbidden in (
        "problem_family",
        "incident_families",
        "recurring_incidents",
        "incident_merges",
        "tag_parents",
        "tag_hierarchy",
    ):
        if table_exists(conn, forbidden):
            errors.append(f"forbidden incident abstraction table exists: {forbidden}")
    tag_dupes = conn.execute(
        "select lower(name), count(*) from tags group by lower(name) having count(*) > 1"
    ).fetchall()
    if tag_dupes:
        errors.append(f"duplicate case-insensitive tags: {tag_dupes!r}")
    alias_dupes = conn.execute(
        "select lower(alias), count(*) from tag_aliases group by lower(alias) having count(*) > 1"
    ).fetchall()
    if alias_dupes:
        errors.append(f"duplicate case-insensitive tag aliases: {alias_dupes!r}")
    alias_name_conflicts = conn.execute(
        """
        select a.alias, t.name
        from tag_aliases a
        join tags t on t.name=a.alias collate nocase
        """
    ).fetchall()
    if alias_name_conflicts:
        errors.append(f"tag alias conflicts with canonical name: {alias_name_conflicts!r}")
    invalid_tags = conn.execute(
        "select tag_id, name from tags where name not glob '[a-z]*'"
    ).fetchall()
    invalid_tags.extend(
        [
            row
            for row in conn.execute("select tag_id, name from tags").fetchall()
            if not CANONICAL_TAG_RE.fullmatch(str(row[1]))
        ]
    )
    if invalid_tags:
        unique_invalid = sorted(set((int(row[0]), str(row[1])) for row in invalid_tags))
        errors.append(f"non-canonical tag names: {unique_invalid!r}")
    untagged_incidents = conn.execute(
        """
        select i.incident_id
        from incidents i
        left join incident_tags it on it.incident_id=i.incident_id
        where it.incident_id is null
        order by i.incident_id
        """
    ).fetchall()
    if untagged_incidents:
        errors.append(f"incidents missing canonical tags: {untagged_incidents!r}")
    if table_exists(conn, "prompt_id_registry"):
        invalid_prompt_ids = conn.execute(
            """
            select prompt_id
            from prompt_id_registry
            where prompt_id < 100000 or prompt_id > 999999
            order by prompt_id
            """
        ).fetchall()
        if invalid_prompt_ids:
            errors.append(f"invalid PROMPT_ID values: {invalid_prompt_ids!r}")
        duplicate_prompt_ids = conn.execute(
            """
            select prompt_id, count(*)
            from prompt_id_registry
            group by prompt_id
            having count(*) > 1
            """
        ).fetchall()
        if duplicate_prompt_ids:
            errors.append(f"duplicate PROMPT_ID values: {duplicate_prompt_ids!r}")
        orphan_parents = conn.execute(
            """
            select child.prompt_id, child.parent_prompt_id
            from prompt_id_registry child
            left join prompt_id_registry parent
              on parent.prompt_id=child.parent_prompt_id
            where child.parent_prompt_id is not null
              and parent.prompt_id is null
            order by child.prompt_id
            """
        ).fetchall()
        if orphan_parents:
            errors.append(f"orphan PROMPT_ID parents: {orphan_parents!r}")
        required_prompt_triggers = {
            "prompt_id_registry_no_delete",
            "prompt_id_identity_immutable",
            "prompt_id_hash_immutable_after_set",
            "prompt_id_state_transition_guard",
            "prompt_id_events_no_update",
            "prompt_id_events_no_delete",
            "prompt_id_event_allocated",
            "prompt_id_event_state_change",
        }
        current_prompt_triggers = {
            row[0]
            for row in conn.execute(
                "select name from sqlite_master where type='trigger' and name like 'prompt_id_%'"
            )
        }
        missing_prompt_triggers = sorted(required_prompt_triggers - current_prompt_triggers)
        if missing_prompt_triggers:
            errors.append(f"missing PROMPT_ID triggers: {missing_prompt_triggers!r}")

    schema_version = conn.execute(
        "select value from schema_meta where key='schema_version'"
    ).fetchone()
    if not schema_version or int(schema_version[0]) < SCHEMA_VERSION:
        errors.append(f"schema_version must be at least {SCHEMA_VERSION}")
    return errors


def retire_orphaned_quota_views(conn: sqlite3.Connection) -> bool:
    """Remove only foreign-owner views with no backing quota table (legacy imports)."""
    if table_exists(conn, "quota_snapshots"):
        return False
    changed = False
    for name in ("quota_overview", "quota_diagnostics"):
        row = conn.execute(
            "SELECT sql FROM sqlite_master WHERE type='view' AND name=?", (name,)
        ).fetchone()
        if row:
            if "quota_snapshots" not in (row[0] or "").lower():
                raise ValueError("unexpected foreign-owner quota view: " + name)
            conn.execute(f"DROP VIEW {name}")
            changed = True
    return changed


def foreign_owner_view_errors(conn: sqlite3.Connection) -> list[str]:
    # Quota data and these views belong to the quota provider.
    names = ("quota_overview", "quota_diagnostics")
    found = {row[0] for row in conn.execute(
        "SELECT name FROM sqlite_master WHERE type='view' AND name IN (?, ?)", names
    )}
    return [f"foreign-owner quota view in MegaVault: {name}" for name in names if name in found]


def validate(*, preserve_untracked: bool = False) -> int:
    errors: list[str] = []
    if not DB.exists():
        errors.append("missing megavault.sqlite")
        print_errors(errors)
        return 1

    conn = connect()
    integrity = conn.execute("PRAGMA integrity_check").fetchone()[0]
    if integrity != "ok":
        errors.append(f"sqlite integrity_check failed: {integrity}")
    fk_errors = conn.execute("PRAGMA foreign_key_check").fetchall()
    if fk_errors:
        errors.append(f"foreign_key_check failed: {fk_errors!r}")
    errors.extend(schema_errors(conn))
    errors.extend(foreign_owner_view_errors(conn))

    ids = [row[0] for row in conn.execute("select project_id from projects")]
    if not ids or any(not isinstance(value, int) or value <= 0 for value in ids):
        errors.append("project_id must be positive integers")
    if len(ids) != len(set(ids)):
        errors.append("duplicate project_id")

    alias_dupes = conn.execute(
        "select alias, count(*) from project_aliases group by alias having count(*) > 1"
    ).fetchall()
    if alias_dupes:
        errors.append(f"duplicate aliases: {alias_dupes!r}")

    if table_exists(conn, 'permanent_ids'):
        errors.append('retired duplicate project registry: permanent_ids')
    for name in ('projects_archive_only', 'projects_immutable_id'):
        if not conn.execute("SELECT 1 FROM sqlite_master WHERE type='trigger' AND name=?", (name,)).fetchone():
            errors.append('missing project lifetime guard: ' + name)

    tracked = git_tracked()
    root_entries = {Path(path).parts[0] for path in tracked} if preserve_untracked else {p.name for p in ROOT.iterdir()}
    unexpected = sorted(root_entries - ROOT_ALLOWLIST)
    if unexpected:
        errors.append(f"unexpected root entries: {unexpected}")

    for path in tracked:
        if path in TRACKED_FORBIDDEN_FILES or path.startswith(TRACKED_FORBIDDEN_PREFIXES):
            errors.append(f"competing tracked registry/artifact: {path}")
        if re.search(r"(^|/)(access\\.env|.*-rsa|.*secret.*|.*token.*)$", path, re.I):
            errors.append(f"tracked secret-like path: {path}")

    tracked_md = {path for path in tracked if path.endswith(".md")}
    # Evaluation docs and fixture prompts belong to this tool's source tree.
    extra_md = sorted(path for path in tracked_md - ALLOWED_TRACKED_MARKDOWN
                      if not path.startswith("tools/skill_evaluation/"))
    if extra_md:
        errors.append(f"extra tracked markdown: {extra_md}")

    errors.extend(protocol_semantic_errors())
    errors.extend(policy_consistency_errors())
    errors.extend(secret_scan_errors(tracked))

    print_errors(errors)
    if errors:
        return 1

    counts = {
        table: conn.execute(f"select count(*) from {table}").fetchone()[0]
        for table in (
            "projects",
            "project_aliases",
            "repositories",
            "hosts",
            "integrations",
            "services",
            "secret_refs",
            "data_assets",
            "database_inventory",
            "incidents",
            "tags",
            "tag_aliases",
            "incident_tags",
            "events",
            "project_components",
            "project_operations",
            "prompt_id_registry",
            "prompt_id_events",
            "capsule_repository_policy",
            "capsule_registry",
            "capsule_artifact_status",
            "capsule_criterion_status",
        )
    }
    print("VALIDATE=PASS " + " ".join(f"{key}={value}" for key, value in counts.items()))
    return 0


def print_errors(errors: list[str]) -> None:
    for error in errors:
        print(f"VALIDATE=FAIL {error}", file=sys.stderr)


def project(alias: str) -> int:
    conn = connect()
    row = conn.execute(
        """
        select p.project_id, p.slug, p.name, p.status, p.archived
        from project_aliases a
        join projects p on p.project_id=a.project_id
        where a.alias=?
        """,
        (alias,),
    ).fetchone()
    if not row:
        print(f"PROJECT=NOT_FOUND alias={alias}", file=sys.stderr)
        return 1
    repo_rows = conn.execute(
        "select location, kind, branch, head, status from repositories where project_id=? order by canonical desc, repository_id",
        (row[0],),
    ).fetchall()
    print(f"project_id={row[0]}")
    print(f"slug={row[1]}")
    print(f"name={row[2]}")
    print(f"status={row[3]}")
    print(f"archived={row[4]}")
    for location, kind, branch, head, status in repo_rows:
        print(f"repo={location};kind={kind};branch={branch or ''};head={head or ''};status={status or ''}")
    return 0


CODEX_PROJECT_FIELDS = (
    "project_id",
    "slug",
    "legacy_status",
    "maintenance_status",
    "project_status",
    "archived",
    "canonical_host",
    "canonical_worktree",
    "repository_kind",
    "canonical_branch",
    "remote_url",
    "head",
    "repository_status",
    "runtime_host",
    "runtime_path",
)


def project_index_row(conn: sqlite3.Connection, project_id: int) -> sqlite3.Row | tuple | None:
    return conn.execute(
        """
        select project_id, slug, legacy_status, maintenance_status, project_status, archived, canonical_host,
               canonical_worktree, repository_kind, canonical_branch, remote_url,
               head, repository_status, runtime_host, runtime_path
        from codex_project_index
        where project_id=?
        """,
        (project_id,),
    ).fetchone()


def project_list_command() -> int:
    conn = connect()
    for row in conn.execute(
        """
        select project_id, slug, legacy_status, maintenance_status, project_status, canonical_host, canonical_worktree,
               runtime_host, runtime_path
        from codex_project_index
        order by project_id
        """
    ):
        print(
            "project_id={};slug={};legacy_status={};maintenance_status={};project_status={};canonical_host={};"
            "canonical_worktree={};runtime_host={};runtime_path={}".format(
                row[0],
                row[1],
                row[2],
                row[3],
                row[4],
                row[5] or "",
                row[6] or "",
                row[7] or "",
                row[8] or "",
            )
        )
    return 0


def print_project_retrieval_rows(rows: list[sqlite3.Row | tuple], fields: tuple[str, ...]) -> None:
    for row in rows:
        print(";".join(f"{field}={value if value is not None else ''}" for field, value in zip(fields, row)))


CODEX_WORK_QUEUE_FIELDS = (
    "project_id",
    "slug",
    "legacy_status",
    "maintenance_status",
    "project_status",
    "canonical_host",
    "canonical_worktree",
    "runtime_host",
    "runtime_path",
    "canonical_branch",
    "remote_url",
)
CODEX_STATUS_LIST_FIELDS = ("project_id", "slug", "project_status")


def project_view_command(view_name: str, fields: tuple[str, ...]) -> int:
    conn = connect()
    field_sql = ", ".join(fields)
    rows = conn.execute(
        f"""
        select {field_sql}
        from {view_name}
        order by project_id
        """
    ).fetchall()
    print_project_retrieval_rows(rows, fields)
    return 0


def project_show_command(project_id: int) -> int:
    conn = connect()
    row = project_index_row(conn, project_id)
    if not row:
        print(f"PROJECT=NOT_FOUND project_id={project_id}", file=sys.stderr)
        return 1
    for label, value in zip(CODEX_PROJECT_FIELDS, row):
        print(f"{label}={value if value is not None else ''}")
    services = conn.execute(
        """
        select coalesce(h.name, ''), s.name, coalesce(s.scope, ''),
               coalesce(s.unit, ''), coalesce(s.runtime_path, ''),
               coalesce(s.state, '')
        from services s
        left join hosts h on h.host_id=s.host_id
        where s.project_id=?
        order by s.service_id
        """,
        (project_id,),
    ).fetchall()
    for host, name, scope, unit, runtime_path, state in services:
        print(
            f"service={name};host={host};scope={scope};unit={unit};"
            f"runtime_path={runtime_path};state={state}"
        )
    return 0


CODEX_PROJECT_CONTEXT_FIELDS = (
    "project_id",
    "slug",
    "project_status",
    "canonical_host",
    "canonical_worktree",
    "runtime_host",
    "runtime_path",
    "canonical_branch",
    "remote_url",
    "components",
    "operations",
)


def codex_project_context_command(project_id: int) -> int:
    conn = connect()
    row = conn.execute(
        """
        select project_id, slug, project_status, canonical_host, canonical_worktree,
               runtime_host, runtime_path, canonical_branch, remote_url,
               components, operations
        from codex_project_context
        where project_id=?
        """,
        (project_id,),
    ).fetchone()
    if not row:
        print(f"CODEX_PROJECT_CONTEXT=NOT_FOUND project_id={project_id}", file=sys.stderr)
        return 1
    print_project_retrieval_rows([row], CODEX_PROJECT_CONTEXT_FIELDS)
    return 0


def project_path_command(project_id: int, status_only: bool = False) -> int:
    conn = connect()
    row = project_index_row(conn, project_id)
    if not row:
        if status_only:
            print("ABSENT")
            return 1
        print(f"PROJECT_PATH=NOT_FOUND project_id={project_id}", file=sys.stderr)
        return 1
    if status_only:
        print(row[4])
        return 0
    ambiguous = conn.execute(
        """
        select count(*)
        from repositories
        where project_id=?
          and repository_kind='local_worktree'
          and canonical=1
          and worktree_path is not null
        """,
        (project_id,),
    ).fetchone()[0]
    if ambiguous > 1:
        print(f"PROJECT_PATH=AMBIGUOUS project_id={project_id}", file=sys.stderr)
        return 1
    path = row[7]
    if row[4] != "LOCAL" or not path:
        print(f"PROJECT_PATH=ABSENT project_id={project_id}", file=sys.stderr)
        return 1
    print(path)
    return 0


def normalize_github_remote(url: str) -> str:
    text = url.strip()
    if text.startswith("git@github.com:"):
        text = "https://github.com/" + text.removeprefix("git@github.com:")
    text = text.removesuffix(".git").rstrip("/")
    return text.lower()


def repo_slug(owner: str, name: str) -> str:
    slug = name.strip().lower()
    slug = re.sub(r"[^a-z0-9]+", "-", slug).strip("-")
    if not slug:
        raise ValueError("empty repository slug")
    return slug


def next_repository_id(conn: sqlite3.Connection) -> str:
    max_id = 0
    for (repository_id,) in conn.execute("select repository_id from repositories"):
        match = re.fullmatch(r"R(\d+)", str(repository_id))
        if match:
            max_id = max(max_id, int(match.group(1)))
    return f"R{max_id + 1:04d}"


def find_registered_github_repo(conn: sqlite3.Connection, *, slug: str, remote_url: str, worktree: str) -> sqlite3.Row | None:
    normalized = normalize_github_remote(remote_url)
    for row in conn.execute(
        """
        select p.project_id, p.slug, r.repository_id, r.remote_url, r.worktree_path
        from projects p
        left join repositories r on r.project_id=p.project_id
        where p.slug=? or r.worktree_path=?
        """,
        (slug, worktree),
    ):
        return row
    for row in conn.execute(
        """
        select p.project_id, p.slug, r.repository_id, r.remote_url, r.worktree_path
        from repositories r
        join projects p on p.project_id=r.project_id
        where r.remote_url is not null
        """
    ):
        if normalize_github_remote(str(row[3])) == normalized:
            return row
    alias_row = conn.execute(
        """
        select p.project_id, p.slug, null as repository_id, null as remote_url, null as worktree_path
        from project_aliases a
        join projects p on p.project_id=a.project_id
        where a.alias in (?, ?)
        """,
        (slug, normalized.removeprefix("https://github.com/")),
    ).fetchone()
    return alias_row


def local_repository_metadata(worktree: str) -> tuple[str, str, str | None, str | None] | None:
    requested = Path(worktree).expanduser()
    root = git_value(str(requested), "rev-parse", "--show-toplevel")
    if not root:
        return None
    root_path = str(Path(root).resolve())
    branch = git_value(root_path, "symbolic-ref", "--quiet", "--short", "HEAD")
    remote_url = git_value(root_path, "remote", "get-url", "origin")
    return root_path, repo_slug("", Path(root_path).name), branch, normalize_remote_url(remote_url)


def local_repository_matches(
    conn: sqlite3.Connection, *, root: str, slug: str, remote_url: str | None
) -> set[int]:
    matches = {
        int(row[0])
        for row in conn.execute(
            "select distinct project_id from repositories where worktree_path=?", (root,)
        )
    }
    if remote_url:
        for project_id, registered_remote in conn.execute(
            "select project_id, remote_url from repositories where remote_url is not null"
        ):
            if normalize_remote_url(str(registered_remote)) == remote_url:
                matches.add(int(project_id))
    if not matches:
        matches.update(
            int(row[0])
            for row in conn.execute("select project_id from projects where slug=?", (slug,))
        )
        matches.update(
            int(row[0])
            for row in conn.execute("select project_id from project_aliases where alias=?", (slug,))
        )
    return matches


def bind_verified_local_host(conn, *, root, remote_url, matches) -> int:
    """Fill only a missing Fedora host on an already registered exact source."""
    try:
        local_fedora = platform.freedesktop_os_release().get("ID") == "fedora"
    except (OSError, ValueError):
        local_fedora = False
    if not local_fedora or len(matches) != 1 or not remote_url:
        conn.close()
        print("REGISTER_LOCAL_REPO=FAIL local_host_identity_unverified", file=sys.stderr)
        return 1
    project_id = next(iter(matches))
    hosts = conn.execute("select host_id from hosts where lower(name)='fedora'").fetchall()
    rows = conn.execute(
        "select repository_id,host_id,remote_url,repository_kind from repositories where project_id=? and worktree_path=? and canonical=1",
        (project_id, root),
    ).fetchall()
    if (len(hosts) != 1 or len(rows) != 1 or rows[0][3] != "local_worktree"
            or normalize_remote_url(str(rows[0][2] or "")) != remote_url
            or rows[0][1] not in (None, hosts[0][0])):
        conn.close()
        print("REGISTER_LOCAL_REPO=FAIL registered_host_identity_conflict", file=sys.stderr)
        return 1
    expected = tuple(rows[0])
    host_id = hosts[0][0]
    remote_head = git_value(root, "ls-remote", "--symref", "origin", "HEAD")
    if (not re.search(r"^ref: refs/heads/[^\s]+\s+HEAD$", remote_head or "", re.MULTILINE)
            or not re.search(r"^[0-9a-f]{40}\s+HEAD$", remote_head or "", re.MULTILINE)):
        conn.close()
        print("REGISTER_LOCAL_REPO=FAIL remote_head_unverified", file=sys.stderr)
        return 1
    from .git_purity_store import writer
    conn.close()
    with writer(DB) as locked:
        current = locked.execute(
            "select repository_id,host_id,remote_url,repository_kind from repositories where project_id=? and worktree_path=? and canonical=1",
            (project_id, root),
        ).fetchall()
        current_hosts = locked.execute("select host_id from hosts where lower(name)='fedora'").fetchall()
        peers = locked.execute(
            "select repository_id from repositories where host_id=? and worktree_path=? and repository_id<>?",
            (host_id, root, expected[0]),
        ).fetchall()
        live = local_repository_metadata(root)
        if (len(current) != 1 or tuple(current[0]) != expected
                or len(current_hosts) != 1 or current_hosts[0][0] != host_id or peers
                or not live or live[0] != root or live[3] != remote_url
                or local_repository_matches(locked, root=root, slug=live[1], remote_url=remote_url) != {project_id}):
            print("REGISTER_LOCAL_REPO=FAIL local_source_identity_changed", file=sys.stderr)
            return 1
        if expected[1] is None:
            locked.execute("update repositories set host_id=? where repository_id=? and host_id is null", (host_id, expected[0]))
    print(f"project_id={project_id}\nrepository_id={expected[0]}\nstatus={'host_bound' if expected[1] is None else 'already_registered'}")
    return 0


def link_first_source(*, project_id: int, root: str, slug: str, branch: str | None,
                      remote_url: str | None) -> int:
    """Bind the first verified source to an existing project with no Git registration."""
    from .git_purity_store import writer
    from .project_scope import active_status, github_remote_name

    def fail(reason):
        print(f"REGISTER_LOCAL_REPO=FAIL {reason}", file=sys.stderr)
        return 1

    try:
        fedora = platform.freedesktop_os_release().get("ID") == "fedora"
    except (OSError, ValueError):
        fedora = False
    from contextlib import closing
    with closing(sqlite3.connect(Path(DB).resolve().as_uri() + '?mode=ro', uri=True)) as db:
        source = installation.repository_slug(db)
    if not source:
        return fail("missing_repository_owner")
    owner = source.split('/')[0]
    if (not fedora or not branch or Path(root).name != slug
            or remote_url != f"https://github.com/{owner}/{slug}"):
        return fail("first_source_identity_unverified")
    head = git_value(root, "rev-parse", "--verify", "HEAD")
    remote = git_value(root, "ls-remote", "--symref", "origin", "HEAD")
    if (not re.fullmatch("[0-9a-f]{40}", head or "")
            or (remote or "").splitlines() != [f"ref: refs/heads/{branch}\tHEAD", f"{head}\tHEAD"]):
        return fail("remote_head_unverified")

    # Do the provider read before taking the DB writer. Resolve the entire
    # project/alias/host identity and recheck the local checkout under the lock.
    with writer(DB) as conn:
        project = conn.execute(
            """select status from projects where project_id=? and slug=?
               and archived=0 and maintenance_status='maintained'""", (project_id, slug)
        ).fetchone()
        hosts = conn.execute("select host_id from hosts where lower(name)='fedora'").fetchall()
        aliases = conn.execute(
            "select 1 from project_aliases where alias in (?,?) and project_id<>?",
            (slug, f"{owner}/{slug}", project_id),
        ).fetchone()
        shared = any(
            (github_remote_name(url) or "").lower() == f"{owner}/{slug}".lower()
            for (url,) in conn.execute(
                "select remote_url from repositories where remote_url is not null and project_id<>?",
                (project_id,),
            )
        )
        if (not project or not active_status(project[0]) or len(hosts) != 1 or aliases or shared
                or local_repository_matches(conn, root=root, slug=slug, remote_url=remote_url) != {project_id}
                or local_repository_metadata(root) != (root, slug, branch, remote_url)
                or git_value(root, "rev-parse", "--verify", "HEAD") != head):
            return fail("first_source_identity_conflict")
        host = hosts[0][0]
        rows = conn.execute(
            """select repository_id,worktree_path,remote_url,branch,host_id,repository_kind,canonical
               from repositories where project_id=?""", (project_id,)
        ).fetchall()
        if rows:
            if len(rows) != 1 or tuple(rows[0])[1:] != (root, remote_url, branch, host, "local_worktree", 1):
                return fail("existing_source_conflict")
            repository_id, status = rows[0][0], "already_registered"
        else:
            repository_id, status = next_repository_id(conn), "source_registered"
            conn.execute(
                """insert into repositories(
                       repository_id,project_id,location,kind,branch,head,status,
                       canonical,repository_kind,host_id,worktree_path,remote_url,runtime_path
                   ) values(?,?,?,'local',?,null,'active',1,'local_worktree',?,?,?,null)""",
                (repository_id, project_id, root, branch, host, root, remote_url),
            )
    print(f"project_id={project_id}\nslug={slug}\nrepository_id={repository_id}\nstatus={status}")
    return 0


def register_local_repo_command(args: argparse.Namespace) -> int:
    metadata = local_repository_metadata(args.worktree)
    if not metadata:
        print("REGISTER_LOCAL_REPO=FAIL not_a_git_worktree", file=sys.stderr)
        return 2
    root, slug, branch, remote_url = metadata
    first_project = getattr(args, "link_project", None)
    if first_project is not None:
        if getattr(args, "bind_local_host", False) or getattr(args, "link_runtime_project", None) is not None:
            print("REGISTER_LOCAL_REPO=FAIL incompatible_binding_options", file=sys.stderr)
            return 1
        return link_first_source(project_id=first_project, root=root, slug=slug,
                                 branch=branch, remote_url=remote_url)
    conn = connect()
    matches = local_repository_matches(conn, root=root, slug=slug, remote_url=remote_url)
    runtime_project = getattr(args, "link_runtime_project", None)
    if getattr(args, "bind_local_host", False):
        if runtime_project is not None:
            conn.close()
            print("REGISTER_LOCAL_REPO=FAIL incompatible_binding_options", file=sys.stderr)
            return 1
        return bind_verified_local_host(conn, root=root, remote_url=remote_url, matches=matches)
    if runtime_project is not None:
        project = conn.execute("select slug from projects where project_id=?", (runtime_project,)).fetchone()
        candidates = conn.execute(
            "select repository_id,remote_url,repository_kind,runtime_path from repositories where project_id=? and canonical=1 and repository_kind<>'local_worktree'",
            (runtime_project,),
        ).fetchall()
        if (matches != {runtime_project} or not project or not remote_url
                or not remote_url.startswith("https://github.com/")
                or remote_url.rsplit("/", 1)[-1] != project[0]
                or len(candidates) != 1 or candidates[0][2] not in {"runtime", "remote_host", "git"}
                or not candidates[0][3]):
            print("REGISTER_LOCAL_REPO=FAIL runtime_source_identity_unverified", file=sys.stderr)
            return 1
        candidate = tuple(candidates[0])
        if candidate[1] is not None:
            if normalize_remote_url(candidate[1]) != remote_url:
                print("REGISTER_LOCAL_REPO=FAIL existing_runtime_source_conflict", file=sys.stderr)
                return 1
            existing_sources = conn.execute(
                """
                select repository_id,host_id,worktree_path,remote_url
                from repositories
                where project_id=? and repository_kind='local_worktree' and canonical=1
                """,
                (runtime_project,),
            ).fetchall()
            exact = [
                row for row in existing_sources
                if row[1] == "H0001" and row[2] == root
                and normalize_remote_url(str(row[3] or "")) == remote_url
            ]
            if len(exact) == 1 and len(existing_sources) == 1:
                print(f"project_id={runtime_project}\nslug={project[0]}\nstatus=already_registered")
                return 0
            if existing_sources:
                print("REGISTER_LOCAL_REPO=FAIL existing_local_source_conflict", file=sys.stderr)
                return 1
            remote_head = git_value(root, "ls-remote", "--symref", "origin", "HEAD")
            match = re.search(r"^ref: refs/heads/([^\s]+)\s+HEAD$", remote_head or "", re.MULTILINE)
            if not match or not re.search(r"^[0-9a-f]{40}\s+HEAD$", remote_head or "", re.MULTILINE):
                print("REGISTER_LOCAL_REPO=FAIL remote_head_unverified", file=sys.stderr)
                return 1
            from .git_purity_store import writer
            conn.close()
            with writer(DB) as locked:
                current = locked.execute(
                    "select repository_id,remote_url,repository_kind,runtime_path from repositories where project_id=? and repository_id=? and canonical=1",
                    (runtime_project, candidate[0]),
                ).fetchall()
                current_sources = locked.execute(
                    "select repository_id from repositories where project_id=? and repository_kind='local_worktree' and canonical=1",
                    (runtime_project,),
                ).fetchall()
                if (len(current) != 1 or tuple(current[0]) != candidate or current_sources
                        or local_repository_matches(locked, root=root, slug=slug, remote_url=remote_url) != {runtime_project}):
                    print("REGISTER_LOCAL_REPO=FAIL runtime_source_identity_changed", file=sys.stderr)
                    return 1
                repository_id = next_repository_id(locked)
                locked.execute(
                    """
                    insert into repositories(
                        repository_id,project_id,location,kind,branch,head,status,
                        canonical,repository_kind,host_id,worktree_path,remote_url,runtime_path
                    ) values(?,?,?,'local',?,null,'active',1,'local_worktree','H0001',?,?,null)
                    """,
                    (repository_id, runtime_project, root, match[1], root, remote_url),
                )
                locked.execute(
                    """update projects set status='active',
                       maintenance_status=case when maintenance_status='unknown' then 'maintained'
                                               else maintenance_status end
                       where project_id=? and archived=0 and upper(coalesce(status,''))='REMOTE_ONLY'""",
                    (runtime_project,),
                )
            print(f"project_id={runtime_project}\nslug={project[0]}\nrepository_id={repository_id}\nstatus=source_registered")
            return 0
        remote_head = git_value(root, "ls-remote", "--symref", "origin", "HEAD")
        match = re.search(r"^ref: refs/heads/([^\s]+)\s+HEAD$", remote_head or "", re.MULTILINE)
        if not match or not re.search(r"^[0-9a-f]{40}\s+HEAD$", remote_head or "", re.MULTILINE):
            print("REGISTER_LOCAL_REPO=FAIL remote_head_unverified", file=sys.stderr)
            return 1
        from .git_purity_store import writer
        conn.close()
        with writer(DB) as locked:
            current = locked.execute(
                "select repository_id,remote_url,repository_kind,runtime_path from repositories where project_id=? and canonical=1",
                (runtime_project,),
            ).fetchall()
            if (len(current) != 1 or tuple(current[0]) != candidate
                    or local_repository_matches(locked, root=root, slug=slug, remote_url=remote_url) != {runtime_project}):
                print("REGISTER_LOCAL_REPO=FAIL runtime_source_identity_changed", file=sys.stderr)
                return 1
            locked.execute(
                "update repositories set remote_url=?,branch=coalesce(branch,?) where repository_id=? and project_id=? and canonical=1 and remote_url is null",
                (remote_url, match[1], candidate[0], runtime_project),
            )
        print(f"project_id={runtime_project}\nslug={project[0]}\nstatus=metadata_enriched")
        return 0
    if len(matches) > 1:
        print("REGISTER_LOCAL_REPO=FAIL ambiguous_registered_identity", file=sys.stderr)
        return 1
    if matches:
        project_id = matches.pop()
        row = conn.execute("select slug from projects where project_id=?", (project_id,)).fetchone()
        if not row:
            print("REGISTER_LOCAL_REPO=FAIL missing_project", file=sys.stderr)
            return 1
        if not conn.execute("select 1 from repositories where project_id=?", (project_id,)).fetchone():
            print("REGISTER_LOCAL_REPO=FAIL project_without_repository use --link-project", file=sys.stderr)
            return 1
        # Enrich only an exact existing canonical local row whose origin was
        # previously unknown. Preserve all known identities and version history.
        candidates = conn.execute(
            "select repository_id, remote_url from repositories where project_id=? and worktree_path=? and canonical=1",
            (project_id, root),
        ).fetchall()
        if remote_url and len(candidates) == 1 and candidates[0][1] is None:
            remote_head = git_value(root, "ls-remote", "--symref", "origin", "HEAD")
            match = re.search(r"^ref: refs/heads/([^\s]+)\s+HEAD$", remote_head or "", re.MULTILINE)
            if not match or not re.search(r"^[0-9a-f]{40}\s+HEAD$", remote_head or "", re.MULTILINE):
                print("REGISTER_LOCAL_REPO=FAIL remote_head_unverified", file=sys.stderr)
                return 1
            from .git_purity_store import writer
            conn.close()
            with writer(DB) as locked:
                conflicts = local_repository_matches(locked, root=root, slug=slug, remote_url=remote_url)
                if conflicts != {project_id}:
                    print("REGISTER_LOCAL_REPO=FAIL ambiguous_registered_identity", file=sys.stderr)
                    return 1
                locked.execute(
                    "update repositories set remote_url=?,branch=coalesce(branch,?) where repository_id=? and project_id=? and worktree_path=? and canonical=1 and remote_url is null",
                    (remote_url, match[1], candidates[0][0], project_id, root),
                )
            status = "metadata_enriched"
        else:
            status = "already_registered"
        print(f"project_id={project_id}")
        print(f"slug={row[0]}")
        print(f"status={status}")
        return 0
    with conn:
        project_id = int(conn.execute("select coalesce(max(project_id), 0) + 1 from projects").fetchone()[0])
        repository_id = next_repository_id(conn)
        conn.execute(
            """
            insert into projects(project_id, slug, name, status, maintenance_status, archived, created_source, notes)
            values(?, ?, ?, 'active', 'maintained', 0, 'local_worktree', ?)
            """,
            (project_id, slug, Path(root).name, "Auto-registered from local Git worktree; unknown facts intentionally omitted."),
        )
        conn.execute("insert into project_aliases(alias, project_id) values(?, ?)", (slug, project_id))
        conn.execute(
            """
            insert into repositories(
                repository_id, project_id, location, kind, branch, head, status,
                canonical, repository_kind, host_id, worktree_path, remote_url, runtime_path
            )
            values(?, ?, ?, 'local', ?, null, 'active', 1, 'local_worktree', null, ?, ?, null)
            """,
            (repository_id, project_id, root, branch, root, remote_url),
        )
    print(f"project_id={project_id}")
    print(f"slug={slug}")
    print(f"repository_id={repository_id}")
    print("status=created")
    return 0


def register_github_repo_command(args: argparse.Namespace) -> int:
    owner = args.owner.strip()
    name = args.name.strip()
    remote_url = args.remote_url.strip()
    default_branch = args.default_branch.strip() or "UNKNOWN"
    worktree = str(Path(args.worktree).expanduser())
    slug = repo_slug(owner, name)
    if normalize_github_remote(remote_url) != f"https://github.com/{owner.lower()}/{name.lower()}":
        print("REGISTER_GITHUB_REPO=FAIL remote_url_owner_name_mismatch", file=sys.stderr)
        return 2
    conn = connect()
    existing = find_registered_github_repo(conn, slug=slug, remote_url=remote_url, worktree=worktree)
    if existing:
        if not conn.execute("select 1 from repositories where project_id=?", (existing[0],)).fetchone():
            print("REGISTER_GITHUB_REPO=FAIL project_without_repository use register-local-repo --link-project",
                  file=sys.stderr)
            return 1
        print(f"project_id={existing[0]}")
        print(f"slug={existing[1]}")
        print("status=already_registered")
        return 0
    with conn:
        project_id = int(conn.execute("select coalesce(max(project_id), 0) + 1 from projects").fetchone()[0])
        repository_id = next_repository_id(conn)
        conn.execute(
            """
            insert into projects(project_id, slug, name, status, maintenance_status, archived, created_source, notes)
            values(?, ?, ?, 'active', 'maintained', 0, 'github_registration', ?)
            """,
            (project_id, slug, name, f"Auto-registered from https://github.com/{owner}/{name}; unknown facts intentionally omitted."),
        )
        conn.execute("insert into project_aliases(alias, project_id) values(?, ?)", (slug, project_id))
        conn.execute(
            """
            insert into repositories(
                repository_id, project_id, location, kind, branch, head, status,
                canonical, repository_kind, host_id, worktree_path, remote_url, runtime_path
            )
            values(?, ?, ?, 'local', ?, null, 'active', 1, 'local_worktree', 'H0001', ?, ?, null)
            """,
            (repository_id, project_id, worktree, None if default_branch == "UNKNOWN" else default_branch, worktree, remote_url.removesuffix(".git")),
        )
    print(f"project_id={project_id}")
    print(f"slug={slug}")
    print(f"repository_id={repository_id}")
    print("status=created")
    return 0


def retire_permanent_project_ids(conn: sqlite3.Connection) -> bool:
    """Projects reserve IDs for life; aliases preserve prior canonical names."""
    changed = False
    if table_exists(conn, 'permanent_ids'):
        incompatible = conn.execute("""SELECT entity_id FROM permanent_ids i
            LEFT JOIN projects p ON p.project_id=i.entity_id
            WHERE i.entity_type<>'project' OR p.project_id IS NULL
               OR (i.canonical_key<>p.slug AND NOT EXISTS
                   (SELECT 1 FROM project_aliases a WHERE a.project_id=p.project_id AND a.alias=i.canonical_key))
               OR (i.retired_at_utc IS NOT NULL AND p.archived=0)""").fetchall()
        if incompatible:
            raise ValueError('permanent_project_identity_not_preserved')
        conn.execute('DROP TABLE permanent_ids')
        changed = True
    for name, sql in (
        ('projects_archive_only', """CREATE TRIGGER projects_archive_only
            BEFORE DELETE ON projects BEGIN
            SELECT RAISE(ABORT,'project identity is permanent; archive instead'); END"""),
        ('projects_immutable_id', """CREATE TRIGGER projects_immutable_id
            BEFORE UPDATE OF project_id ON projects WHEN NEW.project_id<>OLD.project_id BEGIN
            SELECT RAISE(ABORT,'project_id is immutable'); END"""),
    ):
        if not conn.execute("SELECT 1 FROM sqlite_master WHERE type='trigger' AND name=?", (name,)).fetchone():
            conn.execute(sql)
            changed = True
    return changed


def migrate_database() -> int:
    conn = sqlite3.connect(DB)
    conn.isolation_level = None
    try:
        conn.execute("PRAGMA legacy_alter_table=ON")
        conn.execute("PRAGMA foreign_keys=OFF")
        conn.execute("BEGIN")
        schema_version = conn.execute(
            "select value from schema_meta where key='schema_version'"
        ).fetchone()
        incident_schema_current = schema_version and int(schema_version[0]) >= 4
        changed = False
        if not incident_schema_current or not incident_id_is_integer(conn):
            changed = migrate_incident_schema(conn)
        changed = migrate_project_index_schema(conn) or changed
        changed = retire_permanent_project_ids(conn) or changed
        changed = ensure_project_context_schema(conn) or changed
        changed = ensure_prompt_id_schema(conn) or changed
        from ai.capsule_registry import ensure_schema as ensure_capsule_schema
        changed = ensure_capsule_schema(conn) or changed
        from ai.database_inventory import ensure_schema, migrate_legacy_inventory
        changed = ensure_schema(conn) or changed
        changed = bool(migrate_legacy_inventory(conn)) or changed
        from ai.inventory_bootstrap import ensure_schema as ensure_inventory_bootstrap_schema
        changed = ensure_inventory_bootstrap_schema(conn) or changed
        from ai.command_catalog import ensure_schema as ensure_command_catalog_schema
        changed = ensure_command_catalog_schema(conn) or changed
        from ai.service_runtime import ensure_schema as ensure_service_runtime_schema
        changed = ensure_service_runtime_schema(conn) or changed
        from ai.command_run import ensure_schema as ensure_command_run_schema
        changed = ensure_command_run_schema(conn) or changed
        changed = ensure_project_context_schema(conn) or changed
        changed = retire_orphaned_quota_views(conn) or changed
        conn.execute(
            "insert or replace into schema_meta(key, value) values ('schema_version', ?)",
            (str(SCHEMA_VERSION),),
        )
        conn.execute("COMMIT")
    except Exception:
        if conn.in_transaction:
            conn.execute("ROLLBACK")
        raise
    finally:
        conn.execute("PRAGMA legacy_alter_table=OFF")
        conn.execute("PRAGMA foreign_keys=ON")
    fk_errors = conn.execute("PRAGMA foreign_key_check").fetchall()
    if fk_errors:
        print(f"MIGRATE=FAIL foreign_key_check={fk_errors!r}", file=sys.stderr)
        return 1
    status = "changed" if changed else "unchanged"
    version = conn.execute(
        "select value from schema_meta where key='schema_version'"
    ).fetchone()[0]
    print(f"MIGRATE=PASS status={status} schema_version={version}")
    return 0


def print_incident_rows(rows: list[sqlite3.Row | tuple]) -> None:
    for row in rows:
        print(
            "incident_id={};status={};first_seen_utc={};last_seen_utc={};title={}".format(
                row[0],
                row[2],
                row[3] or "",
                row[4] or "",
                row[1],
            )
        )


def tag_list_command() -> int:
    conn = connect()
    for tag_id, name, description in conn.execute(
        "select tag_id, name, coalesce(description, '') from tags order by name"
    ):
        print(f"tag_id={tag_id};name={name};description={description}")
    return 0


def tag_resolve_command(term: str) -> int:
    conn = connect()
    resolved = resolve_tag(conn, term)
    if not resolved:
        print(f"TAG=NOT_FOUND term={term}", file=sys.stderr)
        return 1
    tag_id, canonical_name = resolved
    print(f"tag_id={tag_id}")
    print(f"name={canonical_name}")
    return 0


def tag_create_command(name: str, description: str | None = None) -> int:
    conn = connect()
    resolved = resolve_tag(conn, name)
    if resolved:
        tag_id, canonical_name = resolved
    else:
        with conn:
            tag_id, canonical_name = create_tag(conn, name, description)
    print(f"tag_id={tag_id}")
    print(f"name={canonical_name}")
    return 0


def tag_command(args: argparse.Namespace) -> int:
    if not args.tag_args:
        print("TAG=FAIL missing subcommand or tag name", file=sys.stderr)
        return 2
    if args.tag_args[0] == "list":
        if len(args.tag_args) != 1:
            print("TAG=FAIL usage: megavault.py tag list", file=sys.stderr)
            return 2
        return tag_list_command()
    if args.tag_args[0] == "resolve":
        if len(args.tag_args) != 2:
            print("TAG=FAIL usage: megavault.py tag resolve <term>", file=sys.stderr)
            return 2
        return tag_resolve_command(args.tag_args[1])
    if len(args.tag_args) != 1:
        print("TAG=FAIL usage: megavault.py tag <name>", file=sys.stderr)
        return 2
    try:
        return tag_create_command(args.tag_args[0], args.description)
    except (TagConflictError, ValueError) as exc:
        print(f"TAG=FAIL {exc}", file=sys.stderr)
        return 1


def tag_alias_command(args: argparse.Namespace) -> int:
    conn = connect()
    try:
        with conn:
            alias, tag_id = add_tag_alias(conn, args.alias, args.tag)
    except TagConflictError as exc:
        print(f"TAG_ALIAS=CONFLICT {exc}", file=sys.stderr)
        return 1
    print(f"alias={alias}")
    print(f"tag_id={tag_id}")
    return 0


def incident_tag_command(args: argparse.Namespace) -> int:
    conn = connect()
    try:
        with conn:
            tag_id, canonical_name = link_incident_tag(conn, args.incident_id, args.tag)
    except TagNotFoundError as exc:
        print(f"INCIDENT_TAG=NOT_FOUND {exc}", file=sys.stderr)
        return 1
    print(f"incident_id={args.incident_id}")
    print(f"tag_id={tag_id}")
    print(f"name={canonical_name}")
    return 0


def incident_search_command(args: argparse.Namespace) -> int:
    conn = connect()
    tags = args.tags or args.tag or []
    rows = search_incidents_by_tags(conn, tags)
    print_incident_rows(rows)
    return 0


def incident_command(args: argparse.Namespace) -> int:
    conn = connect()
    row = conn.execute(
        """
        select incident_id, title, status, first_seen_utc, last_seen_utc,
               severity, root_cause, resolution_summary, systems, alerts,
               prompt_refs, source_ref
        from incidents
        where incident_id=?
        """,
        (args.incident_id,),
    ).fetchone()
    if not row:
        print(f"INCIDENT=NOT_FOUND incident_id={args.incident_id}", file=sys.stderr)
        return 1
    labels = (
        "incident_id",
        "title",
        "status",
        "first_seen_utc",
        "last_seen_utc",
        "severity",
        "root_cause",
        "resolution_summary",
        "systems",
        "alerts",
        "prompt_refs",
        "source_ref",
    )
    for label, value in zip(labels, row):
        print(f"{label}={value or ''}")
    tags = conn.execute(
        """
        select t.name
        from incident_tags it
        join tags t on t.tag_id=it.tag_id
        where it.incident_id=?
        order by t.name
        """,
        (args.incident_id,),
    ).fetchall()
    print("tags=" + ",".join(str(tag[0]) for tag in tags))
    related = conn.execute(
        """
        select other.incident_id, other.title, count(*) as shared_tags
        from incident_tags current
        join incident_tags other_tags on other_tags.tag_id=current.tag_id
        join incidents other on other.incident_id=other_tags.incident_id
        where current.incident_id=? and other.incident_id<>?
        group by other.incident_id
        order by shared_tags desc, other.incident_id desc
        limit 10
        """,
        (args.incident_id, args.incident_id),
    ).fetchall()
    for incident_id, title, shared_tags in related:
        print(f"related_incident_id={incident_id};shared_tags={shared_tags};title={title}")
    return 0


def incident_create_command(args: argparse.Namespace) -> int:
    conn = connect()
    try:
        with conn:
            incident_id = create_incident(
                conn,
                title=args.title,
                status=args.status,
                project_id=args.project_id,
                first_seen_utc=args.first_seen_utc,
                last_seen_utc=args.last_seen_utc,
                severity=args.severity,
                root_cause=args.root_cause,
                resolution_summary=args.resolution_summary,
                systems=args.systems,
                alerts=args.alerts,
                prompt_refs=args.prompt_refs,
                commit_refs=args.commit_refs,
                notes=args.notes,
                source_ref=args.source_ref,
                tags=args.tag,
            )
    except TagNotFoundError as exc:
        print(f"INCIDENT_CREATE=TAG_NOT_FOUND {exc}", file=sys.stderr)
        return 1
    print(f"incident_id={incident_id}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)
    validate_parser = sub.add_parser("validate")
    validate_parser.add_argument("--preserve-untracked", action="store_true")
    sub.add_parser("migrate")
    project_parser = sub.add_parser("project")
    project_parser.add_argument("alias")
    sub.add_parser("project-list")
    sub.add_parser("project-work-queue")
    sub.add_parser("project-remote")
    sub.add_parser("project-missing")
    sub.add_parser("project-archived")
    project_context_parser = sub.add_parser("codex-project-context")
    project_context_parser.add_argument("project_id", type=int)
    project_show_parser = sub.add_parser("project-show")
    project_show_parser.add_argument("project_id", type=int)
    project_path_parser = sub.add_parser("project-path")
    project_path_parser.add_argument("--status", action="store_true")
    project_path_parser.add_argument("project_id", type=int)
    prompt_id_parser = sub.add_parser("prompt-id")
    prompt_id_sub = prompt_id_parser.add_subparsers(dest="prompt_id_cmd", required=True)
    prompt_id_show = prompt_id_sub.add_parser('show')
    prompt_id_show.add_argument('prompt_id', type=int)
    register_github_parser = sub.add_parser("register-github-repo")
    register_github_parser.add_argument("--owner", required=True)
    register_github_parser.add_argument("--name", required=True)
    register_github_parser.add_argument("--remote-url", required=True)
    register_github_parser.add_argument("--default-branch", required=True)
    register_github_parser.add_argument("--worktree", required=True)
    register_local_parser = sub.add_parser("register-local-repo")
    register_local_parser.add_argument("--worktree", required=True)
    register_local_parser.add_argument("--link-project", type=int,
        help="Bind the first verified GitHub source to an active project without repositories")
    register_local_parser.add_argument("--bind-local-host", action="store_true",
        help="Bind a missing Fedora host only on an exact, live-verified registered source")
    register_local_parser.add_argument("--link-runtime-project", type=int,
                                       help="Explicitly link a verified GitHub source to an existing remote-only runtime identity")
    tag_parser = sub.add_parser("tag")
    tag_parser.add_argument("tag_args", nargs="+")
    tag_parser.add_argument("--description")
    tag_alias_parser = sub.add_parser("tag-alias")
    tag_alias_parser.add_argument("alias")
    tag_alias_parser.add_argument("tag")
    incident_tag_parser = sub.add_parser("incident-tag")
    incident_tag_parser.add_argument("incident_id", type=int)
    incident_tag_parser.add_argument("tag")
    incident_parser = sub.add_parser("incident")
    incident_parser.add_argument("incident_id", type=int)
    incident_search_parser = sub.add_parser("incident-search")
    incident_search_parser.add_argument("tags", nargs="*")
    incident_search_parser.add_argument("--tag", action="append")
    incident_create_parser = sub.add_parser("incident-create")
    incident_create_parser.add_argument("--title", required=True)
    incident_create_parser.add_argument("--status", required=True)
    incident_create_parser.add_argument("--project-id", type=int)
    incident_create_parser.add_argument("--first-seen-utc")
    incident_create_parser.add_argument("--last-seen-utc")
    incident_create_parser.add_argument("--severity")
    incident_create_parser.add_argument("--root-cause")
    incident_create_parser.add_argument("--resolution-summary")
    incident_create_parser.add_argument("--systems")
    incident_create_parser.add_argument("--alerts")
    incident_create_parser.add_argument("--prompt-refs")
    incident_create_parser.add_argument("--commit-refs")
    incident_create_parser.add_argument("--notes")
    incident_create_parser.add_argument("--source-ref")
    incident_create_parser.add_argument("--tag", action="append", default=[])
    args = parser.parse_args(argv)
    if args.cmd == "validate":
        return validate(preserve_untracked=args.preserve_untracked)
    if args.cmd == "migrate":
        return migrate_database()
    if args.cmd == "project":
        return project(args.alias)
    if args.cmd == "project-list":
        return project_list_command()
    if args.cmd == "project-work-queue":
        return project_view_command("codex_work_queue", CODEX_WORK_QUEUE_FIELDS)
    if args.cmd == "project-remote":
        return project_view_command("codex_remote_projects", CODEX_WORK_QUEUE_FIELDS)
    if args.cmd == "project-missing":
        return project_view_command("codex_missing_projects", CODEX_STATUS_LIST_FIELDS)
    if args.cmd == "project-archived":
        return project_view_command("codex_archived_projects", CODEX_STATUS_LIST_FIELDS)
    if args.cmd == "codex-project-context":
        return codex_project_context_command(args.project_id)
    if args.cmd == "project-show":
        return project_show_command(args.project_id)
    if args.cmd == "project-path":
        return project_path_command(args.project_id, args.status)
    if args.cmd == 'prompt-id':
        return prompt_id_show_command(args.prompt_id)
    if args.cmd == "register-github-repo":
        return register_github_repo_command(args)
    if args.cmd == "register-local-repo":
        return register_local_repo_command(args)
    if args.cmd == "tag":
        return tag_command(args)
    if args.cmd == "tag-alias":
        return tag_alias_command(args)
    if args.cmd == "incident-tag":
        return incident_tag_command(args)
    if args.cmd == "incident":
        return incident_command(args)
    if args.cmd == "incident-search":
        return incident_search_command(args)
    if args.cmd == "incident-create":
        return incident_create_command(args)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
