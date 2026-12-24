#!/usr/bin/env python3
"""Typed human references over existing MegaVault identities."""

from __future__ import annotations

import argparse
import json
import re
import sqlite3
from pathlib import Path


REFERENCE_RE = re.compile(r"^(PRJ|CMD|CR|SD|DB|P)([1-9][0-9]*)$")
MAPPED_PREFIXES = ("CR", "SD", "DB")


def ensure_schema(conn: sqlite3.Connection) -> bool:
    statements = (
        """CREATE TABLE IF NOT EXISTS human_id_mappings (
          sigla TEXT PRIMARY KEY,
          prefix TEXT NOT NULL CHECK(prefix IN ('CR','SD','DB')),
          number INTEGER NOT NULL CHECK(number > 0),
          service_id TEXT REFERENCES services(service_id) ON UPDATE CASCADE ON DELETE RESTRICT,
          database_inventory_id TEXT REFERENCES database_inventory(inventory_id) ON UPDATE CASCADE ON DELETE RESTRICT,
          external_key TEXT,
          source_inventory_id TEXT REFERENCES database_inventory(inventory_id) ON UPDATE CASCADE ON DELETE RESTRICT,
          status TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active','tombstone')),
          created_at TEXT NOT NULL,
          tombstoned_at TEXT,
          CHECK(sigla = prefix || CAST(number AS TEXT)),
          CHECK(
            (prefix='SD' AND service_id IS NOT NULL AND database_inventory_id IS NULL AND external_key IS NULL AND source_inventory_id IS NULL) OR
            (prefix='DB' AND service_id IS NULL AND database_inventory_id IS NOT NULL AND external_key IS NULL AND source_inventory_id IS NULL) OR
            (prefix='CR' AND service_id IS NULL AND database_inventory_id IS NULL AND external_key IS NOT NULL AND source_inventory_id IS NOT NULL)
          ),
          CHECK((status='active' AND tombstoned_at IS NULL) OR (status='tombstone' AND tombstoned_at IS NOT NULL)),
          UNIQUE(prefix, number)
        )""",
        """CREATE UNIQUE INDEX IF NOT EXISTS idx_human_ids_service
          ON human_id_mappings(service_id) WHERE service_id IS NOT NULL""",
        """CREATE UNIQUE INDEX IF NOT EXISTS idx_human_ids_database
          ON human_id_mappings(database_inventory_id) WHERE database_inventory_id IS NOT NULL""",
        """CREATE UNIQUE INDEX IF NOT EXISTS idx_human_ids_external
          ON human_id_mappings(prefix, source_inventory_id, external_key) WHERE external_key IS NOT NULL""",
        """CREATE INDEX IF NOT EXISTS idx_human_ids_status
          ON human_id_mappings(prefix, status, number)""",
        """CREATE TRIGGER IF NOT EXISTS human_ids_no_delete
          BEFORE DELETE ON human_id_mappings BEGIN
          SELECT RAISE(ABORT,'human ID reservations are permanent'); END""",
        """CREATE TRIGGER IF NOT EXISTS human_ids_identity_immutable
          BEFORE UPDATE OF sigla,prefix,number,service_id,database_inventory_id,external_key,source_inventory_id,created_at
          ON human_id_mappings BEGIN
          SELECT RAISE(ABORT,'human ID identity is immutable'); END""",
        """CREATE TRIGGER IF NOT EXISTS human_ids_tombstone_final
          BEFORE UPDATE OF status,tombstoned_at ON human_id_mappings
          WHEN OLD.status='tombstone' AND (NEW.status<>'tombstone' OR NEW.tombstoned_at IS NOT OLD.tombstoned_at) BEGIN
          SELECT RAISE(ABORT,'human ID tombstone is final'); END""",
    )
    names = (
        "human_id_mappings", "idx_human_ids_service", "idx_human_ids_database",
        "idx_human_ids_external", "idx_human_ids_status", "human_ids_no_delete",
        "human_ids_identity_immutable", "human_ids_tombstone_final",
    )
    changed = any(conn.execute(
        "select 1 from sqlite_master where name=?", (name,)
    ).fetchone() is None for name in names)
    for statement in statements:
        conn.execute(statement)
    return changed


def parse_reference(value: str) -> tuple[str, int]:
    match = REFERENCE_RE.fullmatch(value.strip().upper())
    if not match:
        raise ValueError("invalid typed reference")
    return match.group(1), int(match.group(2))


def _next_number(conn: sqlite3.Connection, prefix: str) -> int:
    return int(conn.execute(
        "select coalesce(max(number),0)+1 from human_id_mappings where prefix=?", (prefix,)
    ).fetchone()[0])


def reserve_mapping(
    conn: sqlite3.Connection, prefix: str, *, created_at: str,
    service_id: str | None = None, database_inventory_id: str | None = None,
    external_key: str | None = None, source_inventory_id: str | None = None,
) -> str:
    if prefix not in MAPPED_PREFIXES:
        raise ValueError("direct numeric identities are not duplicated in the mapping table")
    if prefix == "SD":
        existing = conn.execute(
            "select sigla from human_id_mappings where service_id=?", (service_id,)
        ).fetchone()
    elif prefix == "DB":
        existing = conn.execute(
            "select sigla from human_id_mappings where database_inventory_id=?", (database_inventory_id,)
        ).fetchone()
    else:
        existing = conn.execute(
            "select sigla from human_id_mappings where prefix='CR' and source_inventory_id=? and external_key=?",
            (source_inventory_id, external_key),
        ).fetchone()
    if existing:
        return str(existing[0])
    number = _next_number(conn, prefix)
    sigla = f"{prefix}{number}"
    conn.execute(
        """insert into human_id_mappings(
               sigla,prefix,number,service_id,database_inventory_id,external_key,
               source_inventory_id,created_at
             ) values(?,?,?,?,?,?,?,?)""",
        (sigla, prefix, number, service_id, database_inventory_id, external_key,
         source_inventory_id, created_at),
    )
    return sigla


def _archive_source(conn: sqlite3.Connection) -> tuple[str, Path] | None:
    from .installation import rows
    configured = [r for r in rows(conn, "private_input_path") if r["source"] == "codex"]
    if not configured:
        return None
    if len(configured) != 1 or configured[0]["purpose"] != "timeline":
        raise ValueError("ambiguous archive configuration")
    path = Path(configured[0]["location"])
    if not path.is_absolute() or path.resolve() != path or not path.is_file():
        return None
    items = conn.execute(
        """select inventory_id from database_inventory
             where source_path=? and status='present' order by canonical desc,inventory_id limit 2""",
        (str(path),),
    ).fetchall()
    if len(items) != 1:
        return None
    return str(items[0][0]), path


def sync_mappings(conn: sqlite3.Connection, created_at: str) -> dict[str, int]:
    ensure_schema(conn)
    before = {prefix: conn.execute(
        "select count(*) from human_id_mappings where prefix=?", (prefix,)
    ).fetchone()[0] for prefix in MAPPED_PREFIXES}
    for (service_id,) in conn.execute("select service_id from services order by service_id"):
        reserve_mapping(conn, "SD", created_at=created_at, service_id=str(service_id))
    for (inventory_id,) in conn.execute("select inventory_id from database_inventory order by inventory_id"):
        reserve_mapping(conn, "DB", created_at=created_at, database_inventory_id=str(inventory_id))
    archive = _archive_source(conn)
    if archive:
        source_inventory_id, path = archive
        external = sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)
        try:
            for (archive_id,) in external.execute("select archive_id from sessions order by archive_id"):
                reserve_mapping(
                    conn, "CR", created_at=created_at, external_key=str(archive_id),
                    source_inventory_id=source_inventory_id,
                )
        finally:
            external.close()
    return {prefix: conn.execute(
        "select count(*) from human_id_mappings where prefix=?", (prefix,)
    ).fetchone()[0] - before[prefix] for prefix in MAPPED_PREFIXES}


def resolve(conn: sqlite3.Connection, value: str) -> dict[str, object]:
    prefix, number = parse_reference(value)
    sigla = f"{prefix}{number}"
    if prefix == "P":
        row = conn.execute(
            "select id,project_id,title,status from prompt_codex where id=?", (number,)
        ).fetchone()
        labels = ("id", "project_id", "title", "status")
    elif prefix == "PRJ":
        row = conn.execute(
            "select project_id,slug,name,status,archived from projects where project_id=?", (number,)
        ).fetchone()
        labels = ("project_id", "slug", "name", "status", "archived")
    elif prefix == "CMD":
        title_column = "display_title" if "display_title" in {r[1] for r in conn.execute("pragma table_info(project_operations)")} else "'Comando registrato · CMD'||operation_id"
        row = conn.execute(
            f"""select operation_id,project_id,operation,command,scope,risk_level,{title_column}
                 from project_operations where operation_id=?""", (number,)
        ).fetchone()
        labels = ("operation_id", "project_id", "operation", "command", "scope", "risk_level", "display_title")
    else:
        command_run = None
        if prefix == "CR" and conn.execute(
            "select 1 from sqlite_master where type='table' and name='command_runs'"
        ).fetchone():
            command_run = conn.execute(
                """select cr_ref,run_id,operation_id,project_id,host_id,status,requested_at,ended_at,
                          exit_code,coverage,evidence_uri,archive_execution_id
                     from command_runs where cr_number=?""", (number,)
            ).fetchone()
        if command_run:
            labels = ("sigla", "run_id", "operation_id", "project_id", "host_id", "status",
                      "requested_at", "ended_at", "exit_code", "coverage", "evidence_uri",
                      "archive_execution_id")
            row = command_run
        else:
            row = conn.execute(
            """select sigla,prefix,number,service_id,database_inventory_id,
                      external_key,source_inventory_id,status,created_at,tombstoned_at
                 from human_id_mappings where sigla=?""", (sigla,)
            ).fetchone()
            labels = ("sigla", "prefix", "number", "service_id", "database_inventory_id",
                      "external_key", "source_inventory_id", "status", "created_at", "tombstoned_at")
    if row is None:
        raise KeyError(sigla)
    result = {label: row[index] for index, label in enumerate(labels)}
    result.update({"sigla": sigla, "kind": prefix})
    return result


def resolve_command(db_path: Path, value: str) -> int:
    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    try:
        print(json.dumps(resolve(conn, value), ensure_ascii=False, sort_keys=True))
    except (ValueError, KeyError) as exc:
        print(json.dumps({"status": "NOT_FOUND", "reference": value, "reason": str(exc)}))
        return 1
    finally:
        conn.close()
    return 0


def dispatch(argv: list[str], *, db_path: Path) -> int | None:
    if not argv or argv[0] != "resolve-id":
        return None
    parser = argparse.ArgumentParser(prog="megavault.py resolve-id")
    parser.add_argument("reference")
    args = parser.parse_args(argv[1:])
    return resolve_command(db_path, args.reference)
