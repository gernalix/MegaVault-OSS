import json
import io
import sqlite3
import sys
import tempfile
import threading
import time
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT))
from ai import command_run  # noqa: E402


class CommandRunTests(unittest.TestCase):
    def setUp(self):
        self.os_probe = mock.patch("ai.command_run._runtime_os_id", return_value="fedora")
        self.os_probe.start()

    def tearDown(self):
        self.os_probe.stop()

    def fixture(self, root: Path) -> Path:
        db = root / "registry.sqlite"
        py = sys.executable
        with sqlite3.connect(db) as conn:
            conn.executescript(
                """
                pragma foreign_keys=on;
                create table projects(project_id integer primary key,slug text,name text,status text,archived integer);
                create table repositories(repository_id text primary key,project_id integer references projects,
                  canonical integer,worktree_path text,status text);
                create table hosts(host_id text primary key,name text,kind text,os text,path_root text,role text,notes text);
                create table human_id_mappings(sigla text primary key,prefix text,number integer,
                  service_id text,database_inventory_id text,external_key text,source_inventory_id text,
                  status text,created_at text,tombstoned_at text);
                create table project_operations(
                  operation_id integer primary key autoincrement,project_id integer not null references projects,
                  operation text not null,command text not null,scope text not null,host text,workdir text,
                  risk_level text not null,notes text,source_kind text,source_ref text,execution_allowed integer not null default 0,
                  last_seen text,owner text,contract_version text,entrypoint text,argv_json text,input_schema_json text,
                  prerequisites_json text,timeout_seconds integer,idempotency text,enabled_status text,
                  provenance_json text,source_digest text,tombstoned_at text,unique(project_id,operation));
                insert into projects values(1,'one','One','active',0),(2,'two','Two','active',0);
                insert into hosts values('H1','fedora','local_workstation','Fedora Linux 44','/tmp','test',null),
                                        ('H2','demo-host','remote_server','Ubuntu','/tmp','test',null);
                """
            )
            conn.execute("insert into repositories values('R1',1,1,?,'active')", (str(root),))
            conn.execute("insert into repositories values('R2',2,1,?,'active')", (str(root),))
            empty = json.dumps({"type": "object", "properties": {}, "required": [], "additionalProperties": False})
            typed = json.dumps({"type": "object", "properties": {"code": {"type": "integer", "minimum": 0, "maximum": 9}}, "required": ["code"], "additionalProperties": False})
            rows = (
                (1, 1, "pass", py, json.dumps(["-I", "-c", "import sys;sys.exit(0)"]), empty, "fedora", "low", "read_only"),
                (2, 1, "fail", py, json.dumps(["-I", "-c", "import sys;sys.exit(7)"]), empty, "fedora", "low", "read_only"),
                (3, 1, "remote", py, json.dumps(["-I", "-c", "import sys;sys.exit(0)"]), empty, "demo-host", "low", "read_only"),
                (4, 1, "typed", py, json.dumps(["-I", "-c", "import sys;sys.exit(int(sys.argv[1]))", "{code}"]), typed, "fedora", "low", "idempotent"),
                (5, 2, "other", py, json.dumps(["-I", "-c", "import sys;sys.exit(0)"]), empty, "fedora", "low", "read_only"),
                (6, 1, "slow", py, json.dumps(["-I", "-c", "import time;time.sleep(.8)"]), empty, "fedora", "low", "non_idempotent"),
                (7, 1, "missing", "/usr/bin/megavault-miniapp-blocked-probe", "[]", empty, "fedora", "low", "read_only"),
            )
            for op_id, project, key, entry, argv, schema, host, risk, idem in rows:
                conn.execute(
                    """insert into project_operations(operation_id,project_id,operation,command,scope,host,workdir,
                       risk_level,source_kind,execution_allowed,owner,contract_version,entrypoint,argv_json,input_schema_json,
                       prerequisites_json,timeout_seconds,idempotency,enabled_status,source_digest)
                       values(?,?,?,?,?,?,?,?,?,0,?,?,?,?,?,?,?,?,?,?)""",
                    (op_id, project, key, key, key, host, str(root), risk, "manual", "One" if project == 1 else "Two",
                     "megavault.command/v1", entry, argv, schema, "[]", 5, idem, "enabled", f"{op_id:064x}"),
                )
            from ai.command_catalog import ensure_schema as ensure_catalog_schema
            ensure_catalog_schema(conn)
            command_run.ensure_schema(conn)
        for op_id in range(1, 8):
            command_run.authorize(db, f"CMD{op_id}", actor="test", request_key=f"authorize-{op_id:02d}",
                                  allow=True, confirm=f"CMD{op_id}")
        return db

    def execute(self, db: Path, ref: str, key: str, **kwargs):
        return command_run.run_command(db, ref, inputs=kwargs.pop("inputs", []), actor="test",
                                       request_key=key, ea="definitely-no-ea", **kwargs)

    def test_pass_fail_blocked_invalid_idempotent_and_two_projects(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = self.fixture(Path(tmp))
            passed = self.execute(db, "CMD1", "request-pass")
            failed = self.execute(db, "CMD2", "request-fail")
            blocked = self.execute(db, "CMD3", "request-host")
            typed = self.execute(db, "CMD4", "request-typed", inputs=["code=0"])
            other = self.execute(db, "CMD5", "request-other")
            missing = self.execute(db, "CMD7", "request-missing")
            duplicate = self.execute(db, "CMD1", "request-pass")
            self.assertEqual(("PASS", 0), (passed["status"], passed["exit_code"]))
            self.assertEqual(("FAIL", 7), (failed["status"], failed["exit_code"]))
            self.assertEqual(("BLOCKED", "target_host_not_local_fedora"), (blocked["status"], blocked["reason"]))
            self.assertEqual("PASS", typed["status"])
            self.assertEqual(2, other["project_id"])
            self.assertEqual(("BLOCKED", "executable_unavailable_or_not_permitted"), (missing["status"], missing["reason"]))
            self.assertTrue(duplicate["duplicate"])
            self.assertEqual(passed["reference"], duplicate["reference"])
            with self.assertRaisesRegex(ValueError, "input_above_maximum"):
                self.execute(db, "CMD4", "request-invalid", inputs=["code=99"])
            with sqlite3.connect(db) as conn:
                self.assertEqual(6, conn.execute("select count(*) from command_runs").fetchone()[0])
                self.assertEqual(0, len(conn.execute("pragma foreign_key_check").fetchall()))

    def test_background_mail_has_one_active_receipt(self):
        self.enterContext(mock.patch('ai.installation.command_route',side_effect=lambda kind:
            dict(project='fixture-mail',operation='refresh_example') if kind=='mail' else None))
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            db = self.fixture(root)
            with sqlite3.connect(db) as conn:
                conn.execute("insert into projects values(114,'fixture-mail','e-Boks','active',0)")
                conn.execute("insert into repositories values('R114',114,1,?,'active')", (str(root),))
                conn.execute("""insert into project_operations(operation_id,project_id,operation,command,scope,host,workdir,
                    risk_level,source_kind,execution_allowed,owner,contract_version,entrypoint,argv_json,input_schema_json,
                    prerequisites_json,timeout_seconds,idempotency,enabled_status,source_digest)
                    select 8,114,'refresh_example',command,scope,host,workdir,risk_level,source_kind,0,'fixture-mail',
                    contract_version,entrypoint,argv_json,input_schema_json,prerequisites_json,timeout_seconds,'idempotent',
                    enabled_status,source_digest from project_operations where operation_id=6""")
            command_run.authorize(db, "CMD8", actor="test", request_key="authorise-eboks", allow=True, confirm="CMD8")
            first = self.execute(db, "CMD8", "background-one", background=True)
            self.assertEqual("RUNNING", first["status"])
            second = self.execute(db, "CMD8", "background-two", background=True)
            self.assertEqual("BLOCKED", second["status"])
            self.assertEqual("target_busy:" + first["reference"], second["reason"])
            for _ in range(50):
                detail = command_run.get_receipt(db, first["reference"])
                if detail["status"] != "RUNNING":
                    break
                time.sleep(.1)
            self.assertEqual("PASS", detail["status"])

    def test_unsafe_concurrency_is_blocked_and_new_authorization_is_per_request(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = self.fixture(Path(tmp))
            result = {}
            thread = threading.Thread(target=lambda: result.update(first=self.execute(
                db, "CMD6", "request-slow-one", confirm_risk="CMD6")))
            thread.start()
            for _ in range(100):
                with sqlite3.connect(db) as conn:
                    if conn.execute("select count(*) from command_runs where status='RUNNING'").fetchone()[0]:
                        break
                time.sleep(.01)
            second = self.execute(db, "CMD6", "request-slow-two", confirm_risk="CMD6")
            thread.join()
            self.assertEqual("PASS", result["first"]["status"])
            self.assertEqual("BLOCKED", second["status"])
            self.assertTrue(second["reason"].startswith("target_busy:CR"))
            unconfirmed = self.execute(db, "CMD6", "request-slow-three")
            self.assertEqual("explicit_risk_confirmation_required", unconfirmed["reason"])

    def test_crash_reconciliation_fk_timestamps_history_and_ref(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = self.fixture(Path(tmp))
            conn = command_run._connect(db)
            try:
                command = command_run._load_command(conn, "CMD1")
                fingerprint = command_run.digest({"crash": True})
            finally:
                conn.close()
            allocated, run_id = command_run._allocate(db, command, "H1", "test", "request-crash", fingerprint, {}, "crash-target")
            self.assertIsNotNone(run_id)
            result = command_run.reconcile(db, ea="definitely-no-ea")
            receipt = command_run.get_receipt(db, allocated["reference"])
            self.assertEqual((1, 1), (result["examined"], result["finalized"]))
            self.assertEqual("BLOCKED", receipt["status"])
            self.assertTrue(receipt["requested_at"].endswith("Z"))
            with sqlite3.connect(db) as conn:
                self.assertEqual(2, conn.execute("select count(*) from command_run_events where run_id=?", (run_id,)).fetchone()[0])
                self.assertEqual(0, len(conn.execute("pragma foreign_key_check").fetchall()))
                with self.assertRaises(sqlite3.IntegrityError):
                    conn.execute("delete from command_runs where run_id=?", (run_id,))

    def test_authorization_is_digest_bound_and_idempotent(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = self.fixture(Path(tmp))
            duplicate = command_run.authorize(db, "CMD1", actor="test", request_key="authorize-01",
                                              allow=True, confirm="CMD1")
            self.assertTrue(duplicate["duplicate"])
            with sqlite3.connect(db) as conn:
                conn.execute("update project_operations set source_digest=? where operation_id=1", ("f" * 64,))
            blocked = self.execute(db, "CMD1", "request-new-digest")
            self.assertEqual("command_not_authorized", blocked["reason"])

    def test_cli_invalid_typed_input_is_json_and_allocates_no_cr(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = self.fixture(Path(tmp))
            output = io.StringIO()
            with redirect_stdout(output):
                code = command_run.dispatch(
                    ["command", "run", "CMD4", "--request-key", "request-invalid-cli",
                     "--actor", "test", "--input", "code=99"],
                    db_path=db,
                )
            self.assertEqual(2, code)
            self.assertEqual("INVALID", json.loads(output.getvalue())["status"])
            with sqlite3.connect(db) as conn:
                self.assertEqual(0, conn.execute("select count(*) from command_runs").fetchone()[0])


if __name__ == "__main__":
    unittest.main()
