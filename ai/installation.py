"""Installation-specific configuration stored only in the owner's SQLite database.

There are no implicit destinations or grants. Creating these tables installs no
configuration. An independent project must review and supply its own records.
"""
from __future__ import annotations

from contextlib import closing
from pathlib import Path
import re
import sqlite3

from . import private_storage, runtime_db

SCHEMA = (
    """CREATE TABLE IF NOT EXISTS private_installation (
        singleton INTEGER PRIMARY KEY CHECK(singleton=1),
        github_owner TEXT NOT NULL, repository TEXT NOT NULL, branch TEXT NOT NULL,
        ssh_alias TEXT, ssh_wrapper TEXT, bridge_path TEXT, mail_report TEXT,
        phone_model TEXT, history_repository TEXT, roadmap_repository TEXT,
        legacy_repository TEXT,
        source_revision TEXT NOT NULL CHECK(length(source_revision)=40)
    )""",
    """CREATE TABLE IF NOT EXISTS private_remote_root (
        repository_id TEXT PRIMARY KEY NOT NULL, project_id INTEGER NOT NULL,
        runtime_path TEXT NOT NULL, remote_slug TEXT NOT NULL,
        host_name TEXT NOT NULL, UNIQUE(host_name,runtime_path)
    )""",
    """CREATE TABLE IF NOT EXISTS private_consultation_rule (
        path TEXT PRIMARY KEY NOT NULL, match_kind TEXT NOT NULL CHECK(match_kind IN ('exact','suffix','basename')),
        decision TEXT NOT NULL CHECK(decision IN ('selected','blocked','excluded')),
        repository TEXT, changes_json TEXT, source_json TEXT, reason TEXT,
        CHECK((decision='selected' AND changes_json IS NOT NULL AND reason IS NULL)
            OR (decision!='selected' AND changes_json IS NULL AND reason IS NOT NULL))
    )""",
    """CREATE TABLE IF NOT EXISTS private_device_identity (
        alias TEXT PRIMARY KEY NOT NULL, manufacturer TEXT NOT NULL, model TEXT NOT NULL
    )""",
    """CREATE TABLE IF NOT EXISTS private_command_title (
        operation_id INTEGER PRIMARY KEY CHECK(operation_id>0),
        definition_sha256 TEXT NOT NULL CHECK(length(definition_sha256)=64),
        display_title TEXT NOT NULL CHECK(length(trim(display_title))>0)
    )""",
    """CREATE TABLE IF NOT EXISTS private_version_consumer (
        repository TEXT NOT NULL, source_path TEXT NOT NULL, ordinal INTEGER NOT NULL,
        required_text TEXT NOT NULL, PRIMARY KEY(repository,source_path,ordinal)
    )""",
    """CREATE TABLE IF NOT EXISTS private_independent_writer (
        repository TEXT PRIMARY KEY NOT NULL
    )""",
    """CREATE TABLE IF NOT EXISTS private_required_context (
        project_id INTEGER PRIMARY KEY CHECK(project_id>0)
    )""",
    """CREATE TABLE IF NOT EXISTS private_input_path (
        source TEXT PRIMARY KEY NOT NULL, location TEXT NOT NULL CHECK(substr(location,1,1)='/'),
        purpose TEXT NOT NULL CHECK(purpose IN ('timeline','archive','profile','lock','review')),
        source_revision TEXT NOT NULL CHECK(length(source_revision)=40)
    )""",
    """CREATE TABLE IF NOT EXISTS private_retirement_scope (
        singleton INTEGER PRIMARY KEY CHECK(singleton=1), project_id INTEGER NOT NULL,
        repository TEXT NOT NULL, cutoff_utc INTEGER NOT NULL CHECK(cutoff_utc>0),
        task_id TEXT NOT NULL, source_revision TEXT NOT NULL CHECK(length(source_revision)=40),
        enabled INTEGER NOT NULL DEFAULT 0 CHECK(enabled IN (0,1))
    )""",
    """CREATE TABLE IF NOT EXISTS private_retirement_root (
        root TEXT PRIMARY KEY NOT NULL CHECK(substr(root,1,1)='/'), leaf TEXT,
        source_revision TEXT NOT NULL CHECK(length(source_revision)=40)
    )""",
    """CREATE TABLE IF NOT EXISTS private_local_probe (
        name TEXT PRIMARY KEY NOT NULL, port INTEGER NOT NULL CHECK(port BETWEEN 1 AND 65535),
        enabled INTEGER NOT NULL DEFAULT 0 CHECK(enabled IN (0,1))
    )""",
    """CREATE TABLE IF NOT EXISTS private_snapshot_pattern (
        profile TEXT PRIMARY KEY NOT NULL, directory TEXT NOT NULL, file_prefix TEXT NOT NULL,
        owner_root TEXT NOT NULL, timer_prefix TEXT NOT NULL
    )""",
    """CREATE TABLE IF NOT EXISTS private_command_route (
        kind TEXT PRIMARY KEY NOT NULL CHECK(kind IN ('status','mail')),
        project TEXT NOT NULL, operation TEXT NOT NULL, helper TEXT, environment_flag TEXT,
        source_revision TEXT NOT NULL CHECK(length(source_revision)=40),
        enabled INTEGER NOT NULL DEFAULT 0 CHECK(enabled IN (0,1)),
        UNIQUE(project,operation)
    )""",
    """CREATE TABLE IF NOT EXISTS private_reserved_file (
        basename TEXT PRIMARY KEY NOT NULL CHECK(basename<>'' AND instr(basename,'/')=0),
        source_revision TEXT NOT NULL CHECK(length(source_revision)=40)
    )""",
    """CREATE TABLE IF NOT EXISTS private_writer_layout (
        singleton INTEGER PRIMARY KEY CHECK(singleton=1),
        legacy_entry TEXT NOT NULL, state_root TEXT NOT NULL, worktree_root TEXT NOT NULL,
        events_root TEXT NOT NULL, hook_marker TEXT NOT NULL, authorization_basename TEXT NOT NULL,
        source_revision TEXT NOT NULL CHECK(length(source_revision)=40)
    )""",
    """CREATE TABLE IF NOT EXISTS private_installed_adapter (
        singleton INTEGER PRIMARY KEY CHECK(singleton=1),
        profile_platform TEXT NOT NULL, quota_profile TEXT NOT NULL, session_table TEXT NOT NULL,
        source_revision TEXT NOT NULL CHECK(length(source_revision)=40)
    )""",
    """CREATE TABLE IF NOT EXISTS private_health_source (
        position INTEGER PRIMARY KEY CHECK(position>0),
        report_schema TEXT NOT NULL CHECK(length(report_schema)>0),
        source_name TEXT NOT NULL UNIQUE CHECK(length(source_name)>0),
        source_revision TEXT NOT NULL CHECK(length(source_revision)=40)
    )""",
    """CREATE TABLE IF NOT EXISTS private_tag_alias (
        alias TEXT PRIMARY KEY NOT NULL, tag TEXT NOT NULL
    )""",
)


def create_tables(conn):
    """Add empty tables inside the owner's existing migration transaction."""
    if not conn.in_transaction:
        raise ValueError("configuration schema requires an explicit transaction")
    for statement in SCHEMA:
        conn.execute(statement)


def rows(conn, table):
    """Allow an empty installation. A malformed existing table must fail closed."""
    if table not in {ddl.split()[5] for ddl in SCHEMA}:
        raise ValueError("unknown configuration table")
    if not conn.execute("SELECT 1 FROM sqlite_schema WHERE type='table' AND name=?", (table,)).fetchone():
        return []
    cursor = conn.execute('SELECT * FROM "' + table + '"')
    keys = [field[0] for field in cursor.description]
    return [dict(zip(keys, row, strict=True)) for row in cursor]


def local_rows(table):
    """Read an existing owner database without creating one or using a checkout."""
    db = runtime_db.RUNTIME_DB
    if not db.exists() and not db.is_symlink():
        return []
    private_storage.private_dir(db.parent)
    private_storage.private_file(db)
    with closing(sqlite3.connect(db.as_uri() + '?mode=ro', uri=True)) as conn:
        return rows(conn, table)


def profile(conn=None):
    records = (rows(conn, 'private_installation') if conn is not None
               else local_rows('private_installation'))
    if not records:
        return {}
    if len(records) != 1 or records[0]['singleton'] != 1:
        raise ValueError('ambiguous installation profile')
    return records[0]


def repository_slug(conn=None):
    info = profile(conn)
    if not info:
        return None
    owner, name = info['github_owner'], info['repository']
    if (not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9-]{0,38}', owner)
            or not re.fullmatch(r'[A-Za-z0-9_][A-Za-z0-9_.-]{0,99}', name)):
        raise ValueError('invalid owner or repository')
    return owner + '/' + name


def required_path(key):
    value = profile().get(key)
    if not value or not Path(value).is_absolute() or '..' in Path(value).parts:
        raise ValueError('missing or invalid private installation path')
    return Path(value)


def input_path(source, *, optional=False):
    for row in local_rows('private_input_path'):
        if row['source'] == source:
            path = Path(row['location'])
            if not path.is_absolute() or '..' in path.parts:
                raise ValueError('invalid private source path')
            return path
    if optional:
        return None
    raise ValueError('private source unavailable')


def snapshot_pattern():
    patterns = local_rows('private_snapshot_pattern')
    if not patterns:
        return None
    if len(patterns) != 1 or not re.fullmatch(r'[A-Za-z0-9_-]+', patterns[0]['file_prefix']):
        raise ValueError('ambiguous or invalid snapshot pattern')
    return patterns[0]


def command_route(kind):
    """Formatting and background handling only. Never authorize execution here."""
    for row in local_rows("private_command_route"):
        if row["kind"] == kind and row["enabled"] == 1:
            return row
    return None


def matches_route(kind, project, operation):
    rule = command_route(kind)
    return bool(rule and rule["project"] == project and rule["operation"] == operation)


def writer_layout():
    """Preserve configured writer state. Never trust a checkout for path selection."""
    records = local_rows("private_writer_layout")
    if not records:
        return {}
    if len(records) != 1 or records[0]["singleton"] != 1:
        raise ValueError("ambiguous writer configuration")
    result = records[0].copy()
    for key in ("legacy_entry", "state_root", "worktree_root", "events_root"):
        path = Path(result[key])
        if (not path.is_absolute() or path.resolve() != path or path == Path.home()
                or not path.is_relative_to(Path.home())):
            raise ValueError("unsafe writer path")
        result[key] = path
    if (result["legacy_entry"].name != "repo_single_writer.py"
            or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]*[.]json", result["authorization_basename"])
            or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]+", result["hook_marker"])):
        raise ValueError("unsafe writer configuration")
    return result


def adapters():
    """Map old source labels into a portable interface without enabling any sources."""
    records = local_rows("private_installed_adapter")
    if not records:
        return {"profile_platform": "profile_chat", "quota_profile": "usage",
                "session_table": "activity_sessions"}
    if len(records) != 1 or records[0]["singleton"] != 1:
        raise ValueError("ambiguous adapter configuration")
    item = records[0]
    if (not re.fullmatch("[a-z][a-z0-9_]{0,62}", item["profile_platform"])
            or item["profile_platform"] in {"whatsapp", "telegram", "sms"}
            or not re.fullmatch("[a-z][a-z0-9_-]{0,62}", item["quota_profile"])
            or not re.fullmatch("[a-z][a-z0-9_]{0,62}_sessions", item["session_table"])):
        raise ValueError("unsupported adapter identifiers")
    return item
