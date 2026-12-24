"""Human command metadata on the existing catalog, without execution authority."""
from __future__ import annotations

import fcntl
import hashlib
import re
import sqlite3
from contextlib import closing
from pathlib import Path

from .command_catalog import _lock_path, canonical_json, ensure_schema

from . import installation


def validate_title(value: object) -> str:
    if (not isinstance(value, str) or value != value.strip() or not 3 <= len(value) <= 80
            or len(value.split()) < 2 or any(ord(c) < 32 for c in value)
            or '_' in value or '/' in value or re.fullmatch(r'CMD\d+', value, re.I)):
        raise ValueError('display_title_invalid')
    return value


def definition_hash(row) -> str:
    return hashlib.sha256(canonical_json({key: row[key] for key in
        ('project_id', 'operation', 'command', 'scope')}).encode()).hexdigest()


def title_coverage(db_path: Path) -> dict:
    with closing(sqlite3.connect(f'file:{db_path}?mode=ro', uri=True)) as conn:
        conn.row_factory = sqlite3.Row
        if 'display_title' not in {r[1] for r in conn.execute('pragma table_info(project_operations)')}:
            return {'status': 'BLOCKED', 'reason': 'title_schema_missing'}
        rows = conn.execute('select operation_id,project_id,display_title from project_operations').fetchall()
        invalid = []
        titles = {}
        duplicates = []
        neutral = 0
        for row in rows:
            try:
                title = validate_title(row['display_title'])
            except ValueError:
                invalid.append(row['operation_id']); continue
            neutral += title.startswith('Comando registrato · CMD')
            key = (row['project_id'], title.casefold())
            if key in titles:
                duplicates.append([titles[key], row['operation_id']])
            titles[key] = row['operation_id']
        return {'status': 'PASS' if not invalid and not duplicates else 'FAIL',
                'commands': len(rows), 'invalid': invalid, 'duplicates': duplicates, 'neutral_titles': neutral}


def refresh_title_views(conn: sqlite3.Connection) -> None:
    # Existing consumers keep their view names and columns. Only the human
    # label expression changes; no lifecycle or identity is duplicated.
    replacements = {
        'codex_project_context': ("SELECT operation || ':' || risk_level", "SELECT coalesce(nullif(display_title,''),operation) || ' — ' || operation || ':' || risk_level"),
        'telegram_notification_capability_index': ("'DOCUMENTED',po.operation,'operation'", "'DOCUMENTED',coalesce(nullif(po.display_title,''),po.operation),'operation'"),
    }
    for name, (old, new) in replacements.items():
        row = conn.execute("select sql from sqlite_master where type='view' and name=?", (name,)).fetchone()
        if row and old in row[0]:
            conn.execute(f'DROP VIEW {name}')
            conn.execute(row[0].replace(old, new))


def migrate_titles(db_path: Path) -> dict:
    """One additive, backed-up, serialized migration; exact retries are no-ops."""
    lock_path = _lock_path(db_path)
    lock_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    with lock_path.open('a+') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        conn = sqlite3.connect(db_path)
        conn.row_factory = sqlite3.Row
        conn.execute('pragma foreign_keys=on')
        backup = None
        try:
            # Hold the owner lock across backup and BEGIN IMMEDIATE. Other
            # canonical writers use this same lock; SQLite fences outsiders.
            from .inventory_bootstrap import _verified_backup
            seed = {str(r['operation_id']): r for r in installation.rows(conn, 'private_command_title')}
            columns = {r[1] for r in conn.execute('pragma table_info(project_operations)')}
            rows = conn.execute('select * from project_operations').fetchall()
            updates = []
            for row in rows:
                existing = row['display_title'] if 'display_title' in columns else ''
                entry = seed.get(str(row['operation_id']))
                if entry and (not existing or existing.startswith('Comando registrato · CMD')):
                    if entry['definition_sha256'] != definition_hash(row):
                        raise ValueError(f"title_definition_changed:CMD{row['operation_id']}")
                    if existing != entry['display_title']:
                        updates.append((validate_title(entry['display_title']), row['operation_id']))
            needs_schema = 'display_title' not in columns
            if needs_schema or updates:
                backup, backup_sha = _verified_backup(db_path)
                conn.execute('begin immediate')
                ensure_schema(conn)
                refresh_title_views(conn)
                conn.executemany('update project_operations set display_title=? where operation_id=?', updates)
                if conn.execute("select 1 from project_operations where trim(display_title)='' limit 1").fetchone():
                    raise RuntimeError('title_migration_coverage_failed')
                if conn.execute("select 1 from project_operations group by project_id,lower(display_title) having count(*)>1 limit 1").fetchone():
                    raise RuntimeError('title_migration_duplicate_titles')
                if conn.execute('pragma integrity_check').fetchone()[0] != 'ok' or conn.execute('pragma foreign_key_check').fetchall():
                    raise RuntimeError('title_migration_integrity_failed')
                conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()
    return {**title_coverage(db_path), 'updated': len(updates), 'backup': str(backup) if backup else None,
            'backup_sha256': backup_sha if backup else None}
