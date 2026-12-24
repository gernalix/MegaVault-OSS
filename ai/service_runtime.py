"""Derived systemd runtime projections; Fedora System Monitor remains authority."""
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
from typing import Any

from .runtime_db import CANONICAL_LOCK, is_canonical_database

SNAPSHOT_VERSION = "fedora.systemd.snapshot/v1"
PROTOCOL_VERSION = "megavault.systemd-resilience/v1"
SNAPSHOT_TTL_HOURS = 2
REQUIRED_HARDENING_CHECKS = {
    "unit_verified", "retry_bounded", "timeout_bounded", "idempotence",
    "dependencies", "credentials", "restart_or_trigger_policy",
    "reboot_or_login_gate", "observability", "no_duplicate_autostart",
}


def _json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _digest(value: Any) -> str:
    return hashlib.sha256(_json(value).encode()).hexdigest()


def ensure_schema(conn: sqlite3.Connection) -> bool:
    before = conn.total_changes
    for sql in (
        """CREATE TABLE IF NOT EXISTS service_runtime_evidence(
          service_id TEXT PRIMARY KEY REFERENCES services(service_id) ON UPDATE CASCADE ON DELETE CASCADE,
          snapshot_sha256 TEXT NOT NULL CHECK(length(snapshot_sha256)=64), observed_at TEXT NOT NULL, expires_at TEXT,
          authority TEXT NOT NULL CHECK(authority='Fedora System Monitor'), host_id TEXT NOT NULL REFERENCES hosts(host_id),
          scope TEXT NOT NULL CHECK(scope IN ('system','user')), unit TEXT NOT NULL,
          unit_class TEXT NOT NULL CHECK(unit_class IN ('daemon','scheduled_oneshot','event_driven_oneshot','lifecycle','timer')),
          enabled_state TEXT, active_state TEXT, sub_state TEXT, result TEXT,
          last_started_at TEXT, last_ended_at TEXT, next_trigger_at TEXT, restart_count INTEGER NOT NULL CHECK(restart_count>=0),
          run_total INTEGER NOT NULL CHECK(run_total>=0), run_success INTEGER NOT NULL CHECK(run_success>=0 AND run_success<=run_total),
          success_percent REAL CHECK(success_percent IS NULL OR success_percent BETWEEN 0 AND 100),
          success_denominator INTEGER CHECK(success_denominator IS NULL OR success_denominator>=0), window_days INTEGER NOT NULL CHECK(window_days>0),
          journal_coverage TEXT NOT NULL CHECK(journal_coverage IN ('PASS','PARTIAL','UNKNOWN')), coverage_reason TEXT,
          kuma_monitored INTEGER NOT NULL CHECK(kuma_monitored IN (0,1)), kuma_monitor_key TEXT,
          monitoring_verified_at TEXT, definition_digest TEXT CHECK(definition_digest IS NULL OR length(definition_digest)=64),
          evidence_json TEXT NOT NULL)""",
        "CREATE INDEX IF NOT EXISTS idx_service_runtime_host_state ON service_runtime_evidence(host_id,active_state,journal_coverage)",
        """CREATE TABLE IF NOT EXISTS service_runtime_transitions(
          transition_id INTEGER PRIMARY KEY AUTOINCREMENT,
          service_id TEXT NOT NULL REFERENCES services(service_id) ON UPDATE CASCADE ON DELETE CASCADE,
          snapshot_sha256 TEXT NOT NULL CHECK(length(snapshot_sha256)=64), observed_at TEXT NOT NULL,
          from_active_state TEXT, from_sub_state TEXT, to_active_state TEXT, to_sub_state TEXT,
          cause TEXT, UNIQUE(service_id,snapshot_sha256))""",
        "CREATE INDEX IF NOT EXISTS idx_service_transitions_time ON service_runtime_transitions(service_id,observed_at)",
        """CREATE TABLE IF NOT EXISTS service_unit_relationships(
          service_id TEXT PRIMARY KEY REFERENCES services(service_id) ON UPDATE CASCADE ON DELETE CASCADE,
          timer_service_id TEXT REFERENCES services(service_id) ON UPDATE CASCADE ON DELETE SET NULL,
          target_service_id TEXT REFERENCES services(service_id) ON UPDATE CASCADE ON DELETE SET NULL,
          observed_at TEXT NOT NULL, source_snapshot_sha256 TEXT NOT NULL CHECK(length(source_snapshot_sha256)=64))""",
        """CREATE TABLE IF NOT EXISTS service_resilience_validations(
          validation_id INTEGER PRIMARY KEY AUTOINCREMENT,
          service_id TEXT NOT NULL REFERENCES services(service_id) ON UPDATE CASCADE ON DELETE CASCADE,
          protocol_version TEXT NOT NULL CHECK(protocol_version='megavault.systemd-resilience/v1'),
          hardening_validated INTEGER NOT NULL CHECK(hardening_validated IN (0,1)),
          checked_at TEXT NOT NULL, expires_at TEXT NOT NULL, evidence_json TEXT NOT NULL,
          evidence_sha256 TEXT NOT NULL CHECK(length(evidence_sha256)=64), definition_digest TEXT NOT NULL CHECK(length(definition_digest)=64),
          invalidated_at TEXT, UNIQUE(service_id,protocol_version,checked_at))""",
        "CREATE INDEX IF NOT EXISTS idx_service_validation_current ON service_resilience_validations(service_id,hardening_validated,expires_at,invalidated_at)",
        """CREATE TABLE IF NOT EXISTS service_runtime_reconciliations(
          snapshot_sha256 TEXT PRIMARY KEY CHECK(length(snapshot_sha256)=64), host_id TEXT NOT NULL REFERENCES hosts(host_id),
          observed_at TEXT NOT NULL, reconciled_at TEXT NOT NULL, matched INTEGER NOT NULL, missing INTEGER NOT NULL,
          ambiguous INTEGER NOT NULL, unknown INTEGER NOT NULL, payload_json TEXT NOT NULL)""",
    ):
        conn.execute(sql)
    columns = {row[1] for row in conn.execute("PRAGMA table_info(service_runtime_evidence)")}
    if "expires_at" not in columns:
        conn.execute("ALTER TABLE service_runtime_evidence ADD COLUMN expires_at TEXT")
    conn.execute(
        "UPDATE service_runtime_evidence SET expires_at=strftime('%Y-%m-%dT%H:%M:%fZ', observed_at, '+2 hours') "
        "WHERE expires_at IS NULL"
    )
    conn.execute("DROP VIEW IF EXISTS service_runtime_status")
    conn.execute("""CREATE VIEW service_runtime_status AS
      SELECT s.service_id,s.project_id,s.host_id,s.name,s.scope,s.unit,
             s.state AS desired_state,e.observed_at,e.expires_at,
             CASE WHEN e.service_id IS NULL THEN 'missing'
                  WHEN julianday(e.expires_at) <= julianday('now') THEN 'stale'
                  ELSE 'fresh' END AS freshness,
             CASE WHEN e.service_id IS NULL OR julianday(e.expires_at) <= julianday('now') THEN 'UNKNOWN'
                  ELSE upper(coalesce(e.active_state,'UNKNOWN')) END AS runtime_status,
             e.active_state,e.sub_state,e.result,e.journal_coverage,e.coverage_reason,
             e.run_total,e.run_success,e.success_percent,e.success_denominator,e.window_days,
             e.authority,e.snapshot_sha256
      FROM services s LEFT JOIN service_runtime_evidence e USING(service_id)
      WHERE s.scope<>'retired' OR s.scope IS NULL""")
    return conn.total_changes > before


def _unit_index(conn: sqlite3.Connection, host_id: str) -> dict[tuple[str, str], list[str]]:
    index: dict[tuple[str, str], list[str]] = {}
    for service_id, scope, units in conn.execute("SELECT service_id,scope,unit FROM services WHERE host_id=? AND unit IS NOT NULL", (host_id,)):
        normalized_scope = "user" if "user" in str(scope or "").lower() else "system"
        for unit in str(units).split("+"):
            unit = unit.strip()
            if unit:
                index.setdefault((normalized_scope, unit), []).append(str(service_id))
    return index


def reconcile_snapshot(db_path: Path, snapshot_path: Path) -> dict[str, Any]:
    payload = json.loads(snapshot_path.read_text(encoding="utf-8"))
    if payload.get("schema_version") != SNAPSHOT_VERSION or not re.fullmatch(r"H\d{4}", str(payload.get("host_id", ""))):
        raise ValueError("snapshot_contract_invalid")
    sha = _digest(payload)
    lock = CANONICAL_LOCK if is_canonical_database(db_path) else db_path.with_suffix(db_path.suffix + ".service-runtime.lock")
    lock.parent.mkdir(parents=True, exist_ok=True)
    with lock.open("a+") as handle:
        fcntl.flock(handle, fcntl.LOCK_EX)
        conn = sqlite3.connect(db_path)
        conn.execute("PRAGMA foreign_keys=ON")
        try:
            ensure_schema(conn)
            prior = conn.execute("SELECT payload_json FROM service_runtime_reconciliations WHERE snapshot_sha256=?", (sha,)).fetchone()
            if prior:
                result = json.loads(prior[0]); result["idempotent"] = True; return result
            host_id = str(payload["host_id"])
            if not conn.execute("SELECT 1 FROM hosts WHERE host_id=?", (host_id,)).fetchone():
                raise ValueError("snapshot_host_unregistered")
            index = _unit_index(conn, host_id)
            # Fedora System Monitor already discovers runtime units. Reuse that
            # authoritative snapshot to keep the ONE inventory complete, rather
            # than install a competing service scanner/scheduler.
            columns = {r[1] for r in conn.execute("pragma table_info(services)")}
            for item in payload.get("units", []):
                scope, unit = str(item.get("scope")), str(item.get("unit"))
                key = (scope, unit)
                if key in index or scope not in ("system","user"):
                    continue
                if not re.fullmatch(r"[A-Za-z0-9_.@:-]+\.(service|timer|path|socket|mount|automount)", unit):
                    continue
                sid = "SVCU-" + hashlib.sha256(f"{host_id}|{scope}|{unit}".encode()).hexdigest()[:16]
                if conn.execute("select 1 from services where service_id=?", (sid,)).fetchone():
                    raise ValueError("runtime_unit_identity_collision")
                base_columns = "service_id,host_id,name,scope,unit,state,purpose,source_ref"
                values: tuple[Any, ...] = (sid,host_id,unit,scope,unit,"observed_definition",
                   "Unit observed by the existing Fedora System Monitor.","system-monitor:snapshot")
                if "source_kind" in columns:
                    base_columns += ",source_kind,last_seen"
                    values += ("systemd_scan",str(payload["observed_at"]))
                conn.execute(f"insert into services({base_columns}) values({','.join('?' for _ in values)})", values)
                if conn.execute("select 1 from sqlite_master where name='human_id_mappings'").fetchone():
                    from .human_ids import reserve_mapping
                    reserve_mapping(conn,"SD",created_at=str(payload["observed_at"]),service_id=sid)
                index[key] = [sid]
            matched = missing = ambiguous = unknown = duplicate_units = 0
            mappings: dict[tuple[str, str], str] = {}
            for key, values in index.items():
                if len(set(values)) == 1:
                    mappings[key] = values[0]
            selected: dict[str, dict[str, Any]] = {}
            for row in payload.get("units", []):
                key = (str(row.get("scope")), str(row.get("unit")))
                candidates = sorted(set(index.get(key, [])))
                if not candidates:
                    missing += 1; continue
                if len(candidates) != 1:
                    ambiguous += 1; continue
                service_id = candidates[0]
                previous = selected.get(service_id)
                if previous is not None:
                    duplicate_units += 1
                    previous_is_target = previous.get("unit") == previous.get("service_unit")
                    row_is_target = row.get("unit") == row.get("service_unit")
                    if previous_is_target or not row_is_target:
                        continue
                selected[service_id] = row
            for service_id, row in selected.items():
                old = conn.execute("SELECT active_state,sub_state,definition_digest FROM service_runtime_evidence WHERE service_id=?", (service_id,)).fetchone()
                monitor = conn.execute("""SELECT m.kuma_monitor_key,m.last_verified_at FROM periodic_service_evidence e
                  JOIN monitoring_targets m ON m.target_key=e.monitoring_target_key
                  WHERE e.service_id=? AND e.present=1 AND m.kuma_monitor_key IS NOT NULL AND m.last_verified_at IS NOT NULL""", (service_id,)).fetchone()
                coverage = str(row.get("coverage") or "UNKNOWN")
                unknown += coverage == "UNKNOWN"
                observed_at = datetime.fromisoformat(str(payload["observed_at"]).replace("Z", "+00:00"))
                if observed_at.tzinfo is None:
                    raise ValueError("snapshot_observed_at_timezone_required")
                expires_at = observed_at.astimezone(timezone.utc).timestamp() + SNAPSHOT_TTL_HOURS * 3600
                expires_text = datetime.fromtimestamp(expires_at, timezone.utc).isoformat().replace("+00:00", "Z")
                values = (
                    service_id, sha, payload["observed_at"], expires_text, "Fedora System Monitor", host_id, row["scope"], row["unit"], row["class"],
                    row.get("enabled_state"), row.get("active_state"), row.get("sub_state"), row.get("result"), row.get("last_started_at"),
                    row.get("last_ended_at"), row.get("next_trigger_at"), int(row.get("restart_count") or 0), int(row.get("run_total") or 0),
                    int(row.get("run_success") or 0), row.get("success_percent"), row.get("success_denominator"), int(row.get("window_days") or payload["window_days"]),
                    coverage, row.get("coverage_reason"), int(bool(monitor)), monitor[0] if monitor else None, monitor[1] if monitor else None,
                    row.get("definition_digest"), _json(row),
                )
                conn.execute("""INSERT INTO service_runtime_evidence(
                  service_id,snapshot_sha256,observed_at,expires_at,authority,host_id,scope,unit,unit_class,
                  enabled_state,active_state,sub_state,result,last_started_at,last_ended_at,next_trigger_at,restart_count,
                  run_total,run_success,success_percent,success_denominator,window_days,journal_coverage,coverage_reason,
                  kuma_monitored,kuma_monitor_key,monitoring_verified_at,definition_digest,evidence_json)
                  VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                  ON CONFLICT(service_id) DO UPDATE SET snapshot_sha256=excluded.snapshot_sha256,observed_at=excluded.observed_at,
                  expires_at=excluded.expires_at,
                  enabled_state=excluded.enabled_state,active_state=excluded.active_state,sub_state=excluded.sub_state,result=excluded.result,
                  last_started_at=excluded.last_started_at,last_ended_at=excluded.last_ended_at,next_trigger_at=excluded.next_trigger_at,
                  restart_count=excluded.restart_count,run_total=excluded.run_total,run_success=excluded.run_success,success_percent=excluded.success_percent,
                  success_denominator=excluded.success_denominator,window_days=excluded.window_days,journal_coverage=excluded.journal_coverage,
                  coverage_reason=excluded.coverage_reason,kuma_monitored=excluded.kuma_monitored,kuma_monitor_key=excluded.kuma_monitor_key,
                  monitoring_verified_at=excluded.monitoring_verified_at,definition_digest=excluded.definition_digest,evidence_json=excluded.evidence_json""", values)
                if old and (old[0], old[1]) != (row.get("active_state"), row.get("sub_state")):
                    conn.execute("INSERT INTO service_runtime_transitions(service_id,snapshot_sha256,observed_at,from_active_state,from_sub_state,to_active_state,to_sub_state,cause) VALUES(?,?,?,?,?,?,?,?)",
                                 (service_id, sha, payload["observed_at"], old[0], old[1], row.get("active_state"), row.get("sub_state"), row.get("result") or "UNKNOWN"))
                if old and old[2] and row.get("definition_digest") and old[2] != row["definition_digest"]:
                    conn.execute("UPDATE service_resilience_validations SET invalidated_at=? WHERE service_id=? AND invalidated_at IS NULL", (payload["observed_at"], service_id))
                timer_id = mappings.get((row["scope"], str(row.get("timer_unit")))) if row.get("timer_unit") else None
                target_id = mappings.get((row["scope"], str(row.get("service_unit")))) if row.get("service_unit") else None
                conn.execute("""INSERT INTO service_unit_relationships VALUES(?,?,?,?,?) ON CONFLICT(service_id) DO UPDATE SET
                  timer_service_id=excluded.timer_service_id,target_service_id=excluded.target_service_id,observed_at=excluded.observed_at,source_snapshot_sha256=excluded.source_snapshot_sha256""",
                             (service_id, timer_id, target_id, payload["observed_at"], sha))
                matched += 1
            result = {"status": "PASS", "snapshot_sha256": sha, "host_id": host_id, "matched": matched, "missing": missing,
                      "ambiguous": ambiguous, "duplicate_units": duplicate_units, "unknown": unknown, "idempotent": False}
            conn.execute("INSERT INTO service_runtime_reconciliations VALUES(?,?,?,?,?,?,?,?,?)",
                         (sha, host_id, payload["observed_at"], datetime.now(timezone.utc).isoformat(), matched, missing, ambiguous, unknown, _json(result)))
            conn.commit()
            return result
        except Exception:
            conn.rollback(); raise
        finally:
            conn.close()


def coverage(db_path: Path) -> dict[str, Any]:
    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    try:
        total = conn.execute("SELECT COUNT(*) FROM services WHERE scope<>'retired' OR scope IS NULL").fetchone()[0]
        observed = conn.execute("SELECT COUNT(*) FROM service_runtime_evidence").fetchone()[0] if conn.execute("SELECT 1 FROM sqlite_master WHERE name='service_runtime_evidence'").fetchone() else 0
        rows = conn.execute("SELECT journal_coverage,COUNT(*) FROM service_runtime_evidence GROUP BY journal_coverage").fetchall() if observed else []
        freshness = dict(conn.execute("SELECT freshness,COUNT(*) FROM service_runtime_status GROUP BY freshness"))
        newest = conn.execute("SELECT MAX(observed_at) FROM service_runtime_evidence").fetchone()[0] if observed else None
        return {"status": "PASS", "services": total, "observed": observed, "coverage_percent": round(observed*100/total, 2) if total else 0,
                "journal_coverage": dict(rows), "freshness": freshness, "newest_observed_at": newest,
                "limits": ["Only authorized online hosts are observed.", "Missing, expired, remote, and offline evidence is UNKNOWN; historical metrics remain available as stale."]}
    finally:
        conn.close()


def record_validation(db_path: Path, evidence_path: Path) -> dict[str, Any]:
    evidence = json.loads(evidence_path.read_text(encoding="utf-8"))
    if evidence.get("protocol_version") != PROTOCOL_VERSION:
        raise ValueError("resilience_protocol_version_invalid")
    checks = evidence.get("checks")
    if not isinstance(checks, dict) or set(checks) != REQUIRED_HARDENING_CHECKS or not all(isinstance(value, bool) for value in checks.values()):
        raise ValueError("resilience_checks_incomplete")
    checked_at = datetime.fromisoformat(str(evidence["checked_at"]).replace("Z", "+00:00"))
    expires_at = datetime.fromisoformat(str(evidence["expires_at"]).replace("Z", "+00:00"))
    if checked_at.tzinfo is None or expires_at.tzinfo is None or expires_at <= checked_at:
        raise ValueError("resilience_expiry_invalid")
    service_id = str(evidence["service_id"])
    definition_digest = str(evidence["definition_digest"])
    if not re.fullmatch(r"[0-9a-f]{64}", definition_digest):
        raise ValueError("resilience_definition_digest_invalid")
    lock = CANONICAL_LOCK if is_canonical_database(db_path) else db_path.with_suffix(db_path.suffix + ".service-runtime.lock")
    lock.parent.mkdir(parents=True, exist_ok=True)
    with lock.open("a+") as handle:
        fcntl.flock(handle, fcntl.LOCK_EX)
        conn = sqlite3.connect(db_path); conn.execute("PRAGMA foreign_keys=ON")
        try:
            current = conn.execute("SELECT definition_digest FROM service_runtime_evidence WHERE service_id=?", (service_id,)).fetchone()
            if not current or current[0] != definition_digest:
                raise ValueError("resilience_definition_not_current")
            validated = int(all(checks.values()))
            serialized = _json(evidence)
            conn.execute("""INSERT INTO service_resilience_validations(
              service_id,protocol_version,hardening_validated,checked_at,expires_at,evidence_json,evidence_sha256,definition_digest)
              VALUES(?,?,?,?,?,?,?,?)""", (service_id, PROTOCOL_VERSION, validated, evidence["checked_at"], evidence["expires_at"], serialized, hashlib.sha256(serialized.encode()).hexdigest(), definition_digest))
            conn.commit()
            return {"status": "PASS", "service_id": service_id, "protocol_version": PROTOCOL_VERSION,
                    "hardening_validated": bool(validated), "checked_at": evidence["checked_at"], "expires_at": evidence["expires_at"]}
        except Exception:
            conn.rollback(); raise
        finally:
            conn.close()


def dispatch(argv: list[str], *, db_path: Path) -> int | None:
    if not argv or argv[0] != "service-runtime": return None
    parser = argparse.ArgumentParser(prog="megavault.py service-runtime")
    sub = parser.add_subparsers(dest="action", required=True)
    reconcile = sub.add_parser("reconcile"); reconcile.add_argument("--snapshot", required=True, type=Path)
    sub.add_parser("coverage")
    validate = sub.add_parser("validate-resilience"); validate.add_argument("--evidence", required=True, type=Path)
    args = parser.parse_args(argv[1:])
    if args.action == "reconcile": result = reconcile_snapshot(db_path, args.snapshot)
    elif args.action == "validate-resilience": result = record_validation(db_path, args.evidence)
    else: result = coverage(db_path)
    print(json.dumps(result, ensure_ascii=False, sort_keys=True))
    return 0
