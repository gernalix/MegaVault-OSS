from __future__ import annotations

import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from ai.service_runtime import REQUIRED_HARDENING_CHECKS, coverage, ensure_schema, reconcile_snapshot, record_validation


class ServiceRuntimeTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.db = self.root / "registry.sqlite"
        conn = sqlite3.connect(self.db)
        conn.execute("PRAGMA foreign_keys=ON")
        conn.executescript("""
          CREATE TABLE projects(project_id INTEGER PRIMARY KEY);
          CREATE TABLE hosts(host_id TEXT PRIMARY KEY);
          CREATE TABLE services(service_id TEXT PRIMARY KEY,project_id INTEGER REFERENCES projects(project_id),host_id TEXT REFERENCES hosts(host_id),name TEXT NOT NULL,scope TEXT,unit TEXT,state TEXT);
          CREATE TABLE monitoring_targets(target_key TEXT PRIMARY KEY,kuma_monitor_key TEXT,last_verified_at TEXT);
          CREATE TABLE periodic_service_evidence(service_id TEXT PRIMARY KEY REFERENCES services(service_id),present INTEGER,monitoring_target_key TEXT REFERENCES monitoring_targets(target_key));
          INSERT INTO projects VALUES(23); INSERT INTO hosts VALUES('H0001');
          INSERT INTO services VALUES('local',23,'H0001','Local','system','local.service+local.timer','enabled');
          INSERT INTO monitoring_targets VALUES('local-monitor','kuma-1','2026-10-12T10:00:00Z');
          INSERT INTO periodic_service_evidence VALUES('local',1,'local-monitor');
        """)
        ensure_schema(conn)
        conn.commit(); conn.close()

    def tearDown(self) -> None:
        self.temp.cleanup()

    def snapshot(self, *, active: str = "active", digest: str = "a" * 64) -> Path:
        path = self.root / f"snapshot-{active}.json"
        path.write_text(json.dumps({
          "schema_version":"fedora.systemd.snapshot/v1","host_id":"H0001","hostname":"fedora",
          "observed_at":"2026-10-12T10:00:00Z","window_days":30,"units":[{
            "unit":"local.service","scope":"system","timer_unit":"local.timer","service_unit":"local.service",
            "class":"scheduled_oneshot","coverage":"PASS","coverage_reason":None,"enabled_state":"enabled",
            "active_state":active,"sub_state":"exited","result":"success","last_started_at":None,"last_ended_at":None,
            "next_trigger_at":None,"restart_count":0,"run_total":2,"run_success":2,"success_percent":100.0,
            "success_denominator":2,"window_days":30,"definition_digest":digest
          },{
            "unit":"local.timer","scope":"system","timer_unit":"local.timer","service_unit":"local.service",
            "class":"timer","coverage":"PASS","active_state":"active","sub_state":"waiting",
            "restart_count":0,"run_total":2,"run_success":2,"success_percent":100.0,"success_denominator":2,
            "window_days":30,"definition_digest":digest
          }]}, sort_keys=True), encoding="utf-8")
        return path

    def test_reconcile_is_idempotent_and_kuma_requires_verified_relation(self) -> None:
        first = reconcile_snapshot(self.db, self.snapshot())
        second = reconcile_snapshot(self.db, self.snapshot())
        self.assertEqual((first["matched"], first["duplicate_units"], second["idempotent"]), (1, 1, True))
        conn = sqlite3.connect(self.db)
        self.assertEqual(conn.execute("SELECT kuma_monitored,kuma_monitor_key FROM service_runtime_evidence").fetchone(), (1, "kuma-1"))
        self.assertEqual(conn.execute("SELECT COUNT(*) FROM service_runtime_reconciliations").fetchone()[0], 1)
        self.assertEqual(conn.execute("SELECT COUNT(*) FROM service_runtime_transitions").fetchone()[0], 0)
        conn.close()

    def test_transition_and_definition_change_invalidate_validation(self) -> None:
        reconcile_snapshot(self.db, self.snapshot())
        conn = sqlite3.connect(self.db)
        conn.execute("INSERT INTO service_resilience_validations(service_id,protocol_version,hardening_validated,checked_at,expires_at,evidence_json,evidence_sha256,definition_digest) VALUES('local','megavault.systemd-resilience/v1',1,'2026-10-12','2027-10-12','{}',?,?)", ("b"*64, "a"*64))
        conn.commit(); conn.close()
        reconcile_snapshot(self.db, self.snapshot(active="failed", digest="c"*64))
        conn = sqlite3.connect(self.db)
        self.assertEqual(conn.execute("SELECT COUNT(*) FROM service_runtime_transitions").fetchone()[0], 1)
        self.assertIsNotNone(conn.execute("SELECT invalidated_at FROM service_resilience_validations").fetchone()[0])
        conn.close()

    def test_coverage_declares_limits(self) -> None:
        report = coverage(self.db)
        self.assertEqual(report["coverage_percent"], 0)
        self.assertTrue(report["limits"])

    def test_runtime_status_expires_without_losing_history(self) -> None:
        path = self.snapshot()
        path.write_text(path.read_text(encoding="utf-8").replace(
            "2026-10-12T10:00:00Z", "2099-10-12T10:00:00Z"
        ), encoding="utf-8")
        reconcile_snapshot(self.db, path)
        conn = sqlite3.connect(self.db)
        row = conn.execute("SELECT freshness,runtime_status,run_total FROM service_runtime_status").fetchone()
        self.assertEqual(("fresh", "ACTIVE", 2), row)
        conn.execute("UPDATE service_runtime_evidence SET expires_at='2000-01-01T00:00:00Z'")
        stale = conn.execute("SELECT freshness,runtime_status,run_total FROM service_runtime_status").fetchone()
        self.assertEqual(("stale", "UNKNOWN", 2), stale)
        conn.close()

    def test_kuma_loss_and_verified_recovery_are_not_name_inferred(self) -> None:
        first_path = self.snapshot()
        first = json.loads(first_path.read_text(encoding="utf-8")); first["observed_at"] = "2026-10-12T10:01:00Z"
        first_path.write_text(json.dumps(first, sort_keys=True), encoding="utf-8")
        conn = sqlite3.connect(self.db); conn.execute("UPDATE monitoring_targets SET last_verified_at=NULL"); conn.commit(); conn.close()
        reconcile_snapshot(self.db, first_path)
        conn = sqlite3.connect(self.db)
        self.assertEqual(conn.execute("SELECT kuma_monitored FROM service_runtime_evidence").fetchone()[0], 0)
        conn.execute("UPDATE monitoring_targets SET last_verified_at='2026-10-12T10:02:00Z'"); conn.commit(); conn.close()
        second = json.loads(first_path.read_text(encoding="utf-8")); second["observed_at"] = "2026-10-12T10:03:00Z"
        second_path = self.root / "recovered.json"; second_path.write_text(json.dumps(second, sort_keys=True), encoding="utf-8")
        reconcile_snapshot(self.db, second_path)
        conn = sqlite3.connect(self.db)
        self.assertEqual(conn.execute("SELECT kuma_monitored FROM service_runtime_evidence").fetchone()[0], 1)
        conn.close()

    def test_hardening_true_requires_complete_current_evidence_and_expiry(self) -> None:
        reconcile_snapshot(self.db, self.snapshot())
        evidence = self.root / "validation.json"
        evidence.write_text(json.dumps({
          "protocol_version":"megavault.systemd-resilience/v1","service_id":"local",
          "checked_at":"2026-10-12T10:00:00Z","expires_at":"2027-01-12T10:00:00Z",
          "definition_digest":"a"*64,"checks":{name: True for name in REQUIRED_HARDENING_CHECKS},
        }), encoding="utf-8")
        self.assertTrue(record_validation(self.db, evidence)["hardening_validated"])
        value = json.loads(evidence.read_text(encoding="utf-8")); value["checks"].pop("observability")
        evidence.write_text(json.dumps(value), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "checks_incomplete"):
            record_validation(self.db, evidence)


if __name__ == "__main__":
    unittest.main()
