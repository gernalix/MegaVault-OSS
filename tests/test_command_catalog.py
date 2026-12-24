import json
import os
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT))
from ai import command_catalog  # noqa: E402


class CommandCatalogTests(unittest.TestCase):
    def fixture(self, root: Path) -> Path:
        db = root / "registry.sqlite"
        with sqlite3.connect(db) as conn:
            conn.execute("pragma foreign_keys=on")
            conn.executescript(
                """
                create table projects(project_id integer primary key,slug text,name text,status text,archived integer);
                create table repositories(repository_id text primary key,project_id integer references projects,canonical integer,worktree_path text,status text);
                create table project_operations(
                  operation_id integer primary key autoincrement,
                  project_id integer not null references projects,
                  operation text not null,
                  command text not null,
                  scope text not null,
                  host text,
                  workdir text,
                  risk_level text not null,
                  notes text,
                  source_kind text not null default 'manual' check(source_kind in ('manual','discovered')),
                  source_ref text,
                  execution_allowed integer not null default 0,
                  last_seen text,
                  unique(project_id,operation),
                  unique(project_id,command)
                );
                insert into projects values(1,'one','One','active',0);
                insert into projects values(2,'two','Two','active',0);
                insert into projects values(3,'three','Three','archived',1);
                """
            )
            command_catalog.ensure_schema(conn)
        return db

    def manifest(self, project_id: int = 1, state: str = "enabled", description: str = "Inspect state.") -> dict:
        return {
            "contract_version": command_catalog.CONTRACT_VERSION,
            "project_id": project_id,
            "owner": "One",
            "commands": [{
                "key": "inspect",
                "host_scope": "fedora",
                "entrypoint": "python3",
                "argv": ["tools/inspect.py", "--json"],
                "input_schema": {
                    "type": "object", "properties": {"limit": {"type": "integer", "minimum": 1}},
                    "required": [], "additionalProperties": False,
                },
                "working_directory": ".",
                "prerequisites": ["Python 3.12"],
                "timeout_seconds": 30,
                "idempotency": "read_only",
                "risk": "low",
                "state": state,
                "description": description,
            }],
        }

    def write_manifest(self, root: Path, data: dict, name: str = "commands.json") -> Path:
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(data), encoding="utf-8")
        return path

    def event(self, root: Path, manifest: Path, directory: str) -> Path:
        outbox = root / directory
        command_catalog.emit_manifest(manifest, outbox, "a" * 40)
        return next(outbox.glob("CE-*.json"))

    def test_create_update_tombstone_and_retry_preserve_cmd_identity(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            db = self.fixture(root)
            manifest = self.write_manifest(root, self.manifest())
            first = self.event(root, manifest, "outbox1")
            created = command_catalog.ingest_events(db, [first])
            operation_id = created["receipts"][0]["operation_id"]

            manifest.write_text(json.dumps(self.manifest(description="Inspect current state.")), encoding="utf-8")
            updated = self.event(root, manifest, "outbox2")
            update_result = command_catalog.ingest_events(db, [updated])
            self.assertEqual(operation_id, update_result["receipts"][0]["operation_id"])

            manifest.write_text(json.dumps(self.manifest(state="tombstone", description="Retired command.")), encoding="utf-8")
            deleted = self.event(root, manifest, "outbox3")
            delete_result = command_catalog.ingest_events(db, [deleted])
            duplicate = command_catalog.ingest_events(db, [deleted])
            self.assertEqual(operation_id, delete_result["receipts"][0]["operation_id"])
            self.assertEqual(1, duplicate["duplicate"])
            manifest.write_text(json.dumps(self.manifest(description="Attempted revival.")), encoding="utf-8")
            revival = self.event(root, manifest, "outbox4")
            with self.assertRaisesRegex(ValueError, "command_tombstone_final"):
                command_catalog.ingest_events(db, [revival])
            with sqlite3.connect(db) as conn:
                row = conn.execute("select enabled_status,execution_allowed,tombstoned_at from project_operations where operation_id=?", (operation_id,)).fetchone()
                self.assertEqual(("tombstone", 0), row[:2])
                self.assertIsNotNone(row[2])
                self.assertEqual(3, conn.execute("select count(*) from command_catalog_revisions").fetchone()[0])

    def test_definition_change_revokes_execution_authorization(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            db = self.fixture(root)
            manifest = self.write_manifest(root, self.manifest())
            first = self.event(root, manifest, "outbox1")
            operation_id = command_catalog.ingest_events(db, [first])["receipts"][0]["operation_id"]
            with sqlite3.connect(db) as conn:
                conn.execute("update project_operations set execution_allowed=1 where operation_id=?", (operation_id,))
            manifest.write_text(json.dumps(self.manifest(description="Changed reviewed definition.")), encoding="utf-8")
            changed = self.event(root, manifest, "outbox2")
            command_catalog.ingest_events(db, [changed])
            with sqlite3.connect(db) as conn:
                self.assertEqual(0, conn.execute(
                    "select execution_allowed from project_operations where operation_id=?", (operation_id,)
                ).fetchone()[0])

    def test_outbox_survives_without_database_and_is_idempotent(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest = self.write_manifest(root, self.manifest())
            outbox = root / "outbox"
            first = command_catalog.emit_manifest(manifest, outbox, None)
            second = command_catalog.emit_manifest(manifest, outbox, None)
            event = next(outbox.glob("CE-*.json"))
            self.assertEqual((1, 0), (first["created"], first["unchanged"]))
            self.assertEqual((0, 1), (second["created"], second["unchanged"]))
            self.assertEqual(0o600, event.stat().st_mode & 0o777)

    def test_outbox_retry_after_worktree_recreation_preserves_existing_event(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest = self.write_manifest(root, self.manifest())
            outbox = root / "outbox"
            command_catalog.emit_manifest(manifest, outbox, "a" * 40)
            event = next(outbox.glob("CE-*.json"))
            original = event.read_bytes()
            newer = manifest.stat().st_mtime + 60
            os.utime(manifest, (newer, newer))

            retried = command_catalog.emit_manifest(manifest, outbox, "a" * 40)
            self.assertEqual((0, 1), (retried["created"], retried["unchanged"]))
            self.assertEqual(original, event.read_bytes())
            with self.assertRaisesRegex(ValueError, "outbox_event_collision"):
                command_catalog.emit_manifest(manifest, outbox, "b" * 40)
            self.assertEqual(original, event.read_bytes())

    def test_collision_and_batch_failure_roll_back(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            db = self.fixture(root)
            good_manifest = self.write_manifest(root, self.manifest(), "good.json")
            bad_manifest = self.write_manifest(root, self.manifest(project_id=999), "bad.json")
            good = self.event(root, good_manifest, "good-outbox")
            bad = self.event(root, bad_manifest, "bad-outbox")
            with self.assertRaisesRegex(ValueError, "project_not_registered"):
                command_catalog.ingest_events(db, [good, bad])
            with sqlite3.connect(db) as conn:
                self.assertEqual(0, conn.execute("select count(*) from command_catalog_events").fetchone()[0])
                raw = json.loads(good.read_text())
                conn.execute("insert into command_catalog_events(event_id,project_id,operation_key,action,contract_version,payload_json,payload_sha256,source_ref,source_commit,occurred_at,ingested_at,status) values(?,?,?,?,?,?,?,?,?,?,?,'rejected')",
                             (raw["event_id"],1,"inspect","upsert",command_catalog.CONTRACT_VERSION,"{}","0"*64,"x",None,"x","x"))
            with self.assertRaisesRegex(ValueError, "event_id_collision"):
                command_catalog.ingest_events(db, [good])

    def test_input_safety_rejects_shell_and_open_schema(self):
        data = self.manifest()
        data["commands"][0]["argv"] = ["tools/inspect.py;rm"]
        with self.assertRaisesRegex(ValueError, "argv_shell_syntax_forbidden"):
            command_catalog.validate_manifest_data(data)
        data = self.manifest()
        data["commands"][0]["input_schema"]["additionalProperties"] = True
        with self.assertRaisesRegex(ValueError, "input_schema_must_be_closed_object"):
            command_catalog.validate_manifest_data(data)

    def test_digest_is_checkout_independent_and_event_requires_utc(self):
        first = command_catalog.validate_manifest_data(self.manifest(), source_ref="/one/clone/.megavault/commands-v1.json")
        second = command_catalog.validate_manifest_data(self.manifest(), source_ref="/two/worktree/.megavault/commands-v1.json")
        self.assertEqual(first["commands"][0]["source_digest"], second["commands"][0]["source_digest"])
        event = command_catalog.build_events(first, source_commit="a" * 40, occurred_at="2026-10-12T10:00:00+02:00")[0]
        with self.assertRaisesRegex(ValueError, "event_occurred_at_not_utc"):
            command_catalog.validate_event(event)

    def test_coverage_reports_pass_partial_and_blocked(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            db = self.fixture(root)
            repo1, repo2 = root / "repo1", root / "repo2"
            (repo1 / ".megavault").mkdir(parents=True)
            repo2.mkdir()
            manifest = self.write_manifest(repo1 / ".megavault", self.manifest(), "commands-v1.json")
            event = self.event(root, manifest, "coverage-outbox")
            command_catalog.ingest_events(db, [event])
            with sqlite3.connect(db) as conn:
                conn.execute("insert into repositories values('R1',1,1,?,'active')", (str(repo1),))
                conn.execute("insert into repositories values('R2',2,1,?,'active')", (str(repo2),))
            report = command_catalog.coverage_report(db)
            self.assertEqual({"PASS": 1, "PARTIAL": 1, "BLOCKED": 1}, report["counts"])


if __name__ == "__main__":
    unittest.main()
