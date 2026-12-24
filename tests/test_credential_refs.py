import contextlib
import io
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from ai import credential_refs as secret_refs


class PreservationReferenceTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.parent = Path(self.temporary.name)
        self.parent.chmod(0o700)
        self.root = self.parent / "secrets"
        self.root.mkdir(mode=0o700)
        self.source = self.root / "source"
        self.backup = self.root / "backup"
        # Synthetic test inputs never use native providers or the live DB.
        for p in (self.source, self.backup):
            p.write_bytes(b"SYNTHETIC-NON-CREDENTIAL")
            p.chmod(0o600)
        self.db = self.parent / "fixture.sqlite"
        with sqlite3.connect(self.db) as c:
            c.executescript("""CREATE TABLE projects(project_id INTEGER PRIMARY KEY);
                CREATE TABLE hosts(host_id TEXT PRIMARY KEY);
                INSERT INTO projects VALUES(42); INSERT INTO hosts VALUES('H0001');
                CREATE TABLE secret_refs(secret_ref_id TEXT PRIMARY KEY,project_id INTEGER REFERENCES projects,
                host_id TEXT REFERENCES hosts,name TEXT UNIQUE,classification TEXT,ref_path TEXT,secret_type TEXT,
                consumers TEXT,validation TEXT,last_verified TEXT,notes TEXT);""")
        self.addCleanup(mock.patch.stopall)
        mock.patch.object(secret_refs, "PRIVATE_ROOT", self.root).start()
        mock.patch.object(secret_refs, "STOP", self.parent / "STOP").start()

    def run_cli(self, project=42):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            code = secret_refs.dispatch(["secret-ref", "record-preservation", "--project-id", str(project),
                "--path", str(self.source), "--backup", str(self.backup)], db_path=self.db)
        self.assertNotIn("SYNTHETIC-NON-CREDENTIAL", output.getvalue())
        return code, json.loads(output.getvalue())

    def test_idempotent_metadata_only_and_foreign_keys(self):
        self.assertEqual(0, self.run_cli()[0])
        code, retry = self.run_cli()
        self.assertEqual(0, code)
        self.assertTrue(retry["duplicate"])
        self.assertFalse(retry["values_stored"])
        with sqlite3.connect(self.db) as c:
            rows = c.execute("SELECT * FROM secret_refs").fetchall()
            self.assertEqual(1, len(rows))
            self.assertNotIn("SYNTHETIC-NON-CREDENTIAL", repr(rows))
            self.assertEqual([], c.execute("PRAGMA foreign_key_check").fetchall())

    def test_stop_and_unknown_project_allocate_nothing(self):
        self.assertEqual(2, self.run_cli(999)[0])
        (self.parent / "STOP").touch()
        self.assertEqual((2, {"status": "BLOCKED", "reason": "safety_hold"}), self.run_cli())
        with sqlite3.connect(self.db) as c:
            self.assertEqual(0, c.execute("SELECT COUNT(*) FROM secret_refs").fetchone()[0])

    def test_mismatch_permissions_link_and_outside_root(self):
        self.backup.write_bytes(b"DIFFERENT-SYNTHETIC")
        self.assertEqual(2, self.run_cli()[0])
        self.backup.write_bytes(self.source.read_bytes())
        self.backup.chmod(0o644)
        self.assertEqual(2, self.run_cli()[0])
        self.backup.chmod(0o600)
        outside = self.parent / "outside"
        self.backup.rename(outside)
        self.backup.symlink_to(outside)
        self.assertEqual(2, self.run_cli()[0])

    def test_existing_reference_conflict_does_not_overwrite(self):
        self.assertEqual(0, self.run_cli()[0])
        with sqlite3.connect(self.db) as c:
            c.execute("UPDATE secret_refs SET consumers='existing-active-consumer'")
        code, result = self.run_cli()
        self.assertEqual((2, "existing_reference_conflict"), (code, result["reason"]))
        with sqlite3.connect(self.db) as c:
            self.assertEqual("existing-active-consumer", c.execute("SELECT consumers FROM secret_refs").fetchone()[0])

    def native_fixture(self, value=b"SYNTHETIC-NON-CREDENTIAL"):
        native = self.parent / "native.env"
        native.write_bytes(b'export MAP_API_TOKEN = "' + value + b'"\n')
        native.chmod(0o600)
        reference = self.run_cli()[1]["reference_id"]
        with sqlite3.connect(self.db) as c:
            c.execute("INSERT INTO secret_refs(secret_ref_id,project_id,host_id,name,classification,ref_path,secret_type) VALUES('SEC0003',42,'H0001','native-map','existing',?,'env')", (str(native),))
        return native, reference

    def supersede_cli(self, reference):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            code = secret_refs.dispatch(["secret-ref", "supersede-preservation", "--reference-id", reference,
                "--native-reference-id", "SEC0003"], db_path=self.db)
        self.assertNotIn("SYNTHETIC-NON-CREDENTIAL", output.getvalue())
        return code, json.loads(output.getvalue())

    def test_supersede_appends_only_notes_and_is_idempotent(self):
        native, reference = self.native_fixture()
        with sqlite3.connect(self.db) as c:
            c.row_factory = sqlite3.Row
            before = {r['secret_ref_id']: dict(r) for r in c.execute('SELECT * FROM secret_refs')}
        code, result = self.supersede_cli(reference)
        self.assertEqual(0, code)
        self.assertFalse(result['duplicate'])
        self.assertEqual([True, True], result['copies_present'])
        self.assertFalse(result['files_removed'])
        with sqlite3.connect(self.db) as c:
            c.row_factory = sqlite3.Row
            after = {r['secret_ref_id']: dict(r) for r in c.execute('SELECT * FROM secret_refs')}
        self.assertEqual(before['SEC0003'], after['SEC0003'])
        self.assertEqual({k:v for k,v in before[reference].items() if k!='notes'}, {k:v for k,v in after[reference].items() if k!='notes'})
        self.assertTrue(after[reference]['notes'].startswith(before[reference]['notes'] + secret_refs.CORRECTION_MARKER))
        self.assertTrue(self.supersede_cli(reference)[1]['duplicate'])
        self.assertEqual(native.read_bytes(), b'export MAP_API_TOKEN = "SYNTHETIC-NON-CREDENTIAL"\n')

    def test_native_mismatch_permissions_scope_and_stop_allocate_nothing(self):
        native, reference = self.native_fixture(b'DIFFERENT-SYNTHETIC')
        self.assertEqual(2, self.supersede_cli(reference)[0])
        native.write_bytes(b'MAP=SYNTHETIC-NON-CREDENTIAL\n')
        native.chmod(0o644)
        self.assertEqual(2, self.supersede_cli(reference)[0])
        native.chmod(0o600)
        with sqlite3.connect(self.db) as c:
            c.execute("UPDATE secret_refs SET consumers='active-consumer' WHERE secret_ref_id=?",(reference,))
        self.assertEqual(2, self.supersede_cli(reference)[0])
        (self.parent/'STOP').touch()
        self.assertEqual('safety_hold', self.supersede_cli(reference)[1]['reason'])
        with sqlite3.connect(self.db) as c:
            self.assertNotIn(secret_refs.CORRECTION_MARKER, c.execute('SELECT notes FROM secret_refs WHERE secret_ref_id=?',(reference,)).fetchone()[0])
            self.assertEqual(2, c.execute('SELECT COUNT(*) FROM secret_refs').fetchone()[0])

    def test_retry_after_authorized_copy_removal_does_not_claim_fresh_equality(self):
        native, reference = self.native_fixture()
        self.assertEqual(0, self.supersede_cli(reference)[0])
        self.source.unlink()
        self.backup.unlink()
        code, result = self.supersede_cli(reference)
        self.assertEqual(0, code)
        self.assertEqual('historic_verified_at_correction', result['comparison'])
        self.assertEqual([False,False],result['copies_present'])
        self.assertTrue(native.exists())

    def test_invalid_native_reference_link_and_correction_conflict(self):
        native, reference = self.native_fixture()
        target = self.parent/'actual-native'
        native.rename(target)
        native.symlink_to(target)
        self.assertEqual(2,self.supersede_cli(reference)[0])
        native.unlink()
        target.rename(native)
        self.assertEqual(0,self.supersede_cli(reference)[0])
        with sqlite3.connect(self.db) as c:
            c.execute("UPDATE secret_refs SET notes=notes||'unexpected' WHERE secret_ref_id=?",(reference,))
        self.assertEqual('existing_correction_conflict',self.supersede_cli(reference)[1]['reason'])


if __name__ == "__main__":
    unittest.main()
