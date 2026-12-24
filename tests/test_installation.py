"""Privacy regressions using temporary SQLite files and in-memory records only."""
from contextlib import closing
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

from ai import database_inventory as inventory, git_cloud, git_remote_roots
from ai import installation, private_storage, prompt_transport, runtime_db


class InstallationTests(unittest.TestCase):
    def setUp(self):
        self.home = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.path = self.home / "state" / "test.sqlite"
        self.alias = self.home / "checkout" / "test.sqlite"
        self.enterContext(patch.object(runtime_db, "RUNTIME_DB", self.path))
        self.enterContext(patch.object(runtime_db, "COMPATIBILITY_DB", self.alias))

    def initialize(self):
        private_storage.private_dir(self.path.parent)
        self.path.touch(mode=0o600)
        db = self.enterContext(closing(sqlite3.connect(self.path)))
        db.execute("BEGIN")
        installation.create_tables(db)
        db.commit()
        return db

    def test_absence_has_no_side_effects(self):
        with patch.object(prompt_transport.subprocess, "run") as process, patch.object(git_cloud, "gh_api") as api:
            self.assertEqual({}, installation.profile())
            self.assertIsNone(git_cloud.latest())
            self.assertEqual({}, git_remote_roots.reviewed_roots())
            self.assertIsNone(installation.command_route("status"))
            with self.assertRaises(RuntimeError):
                prompt_transport.remote({"text": "synthetic"})
            with self.assertRaises(ValueError):
                installation.input_path("unknown")
            api.assert_not_called()
            process.assert_not_called()
        self.assertFalse(self.path.parent.exists())

    def test_owner_transaction_and_rollback(self):
        with closing(sqlite3.connect(":memory:")) as db:
            with self.assertRaises(ValueError):
                installation.create_tables(db)
            db.execute("BEGIN")
            installation.create_tables(db)
            installation.create_tables(db)
            for sql in installation.SCHEMA:
                self.assertEqual([], installation.rows(db, sql.split()[5]))
            db.rollback()
            self.assertEqual([], db.execute("SELECT name FROM sqlite_schema").fetchall())
            with self.assertRaises(ValueError):
                installation.rows(db, "unrelated")

    def test_separate_owner_file_and_untrusted_locations(self):
        db = self.initialize()
        db.execute("""INSERT INTO private_installation
                    (singleton,github_owner,repository,branch,source_revision) VALUES(1,?,?,?,?)""",
                   ("demo-org","app","main","a"*40))
        db.commit()
        self.assertEqual("demo-org/app",installation.repository_slug())
        db.execute("UPDATE private_installation SET github_owner='../demo'")
        db.commit()
        with self.assertRaises(ValueError):
            installation.repository_slug()
        self.path.chmod(0o644)
        with self.assertRaises(PermissionError):
            installation.profile()
        self.path.chmod(0o600)
        self.alias.parent.mkdir()
        self.alias.symlink_to(self.path)
        with patch.object(runtime_db,"RUNTIME_DB",self.alias), self.assertRaises(ValueError):
            installation.profile()

    def test_preexisting_grants_do_not_expose_the_owner_or_its_alias(self):
        db = self.initialize()
        self.alias.parent.mkdir()
        self.alias.symlink_to(self.path)
        db.execute("""CREATE TABLE database_inventory (
             inventory_id TEXT, source_path TEXT, classification TEXT, host_id TEXT,
             volume_key TEXT, datasette_expose INTEGER, sync_to_oracle INTEGER)""")
        extra = self.home / "renamed.sqlite"
        extra.hardlink_to(self.path)
        paths = (self.path, self.alias, extra, Path(str(self.path) + "-wal"),
                 self.home / "private-settings.sqlite", self.home / "projection.sqlite")
        for i,path in enumerate(paths):
            db.execute("INSERT INTO private_consultation_rule VALUES(?, 'exact','selected',NULL,'[]',NULL,NULL)",
                       (str(path),))
            db.execute("INSERT INTO database_inventory VALUES(?,?,'canonical','H0001',NULL,1,1)",
                       (str(i),str(path)))
        counts, _ = inventory.apply_phase_c_decisions(db)
        self.assertEqual(dict(excluded=5,selected=1,blocked=0),counts)
        self.assertEqual([(0,0)] * 5 + [(1,1)], db.execute(
            "SELECT datasette_expose,sync_to_oracle FROM database_inventory ORDER BY inventory_id").fetchall())
        total = db.total_changes
        inventory.apply_phase_c_decisions(db)
        self.assertEqual(total, db.total_changes)

    def test_writer_config_is_private_and_never_escapes_home(self):
        db = self.initialize()
        with patch.object(Path, "home", return_value=self.home):
            self.assertEqual({}, installation.writer_layout())
            paths = [str(self.home / name) for name in
                     ("bin/repo_single_writer.py", "state", "worktrees", "events")]
            db.execute("INSERT INTO private_writer_layout VALUES(1,?,?,?,?,?,?,?)",
                       (*paths, "fixture-writer-v1", "fixture.json", "1"*40))
            db.commit()
            self.assertEqual(self.home / "worktrees", installation.writer_layout()["worktree_root"])
            db.execute("UPDATE private_writer_layout SET events_root=?", (str(self.home.parent),))
            db.commit()
            with self.assertRaises(ValueError):
                installation.writer_layout()

    def test_adapter_config_is_optional_and_validated(self):
        db = self.initialize()
        self.assertEqual("usage", installation.adapters()["quota_profile"])
        db.execute("INSERT INTO private_installed_adapter VALUES(1,?,?,?,?)",
                   ("archive", "usage-test", "example_sessions", "2"*40))
        db.commit()
        self.assertEqual("example_sessions", installation.adapters()["session_table"])
        db.execute("UPDATE private_installed_adapter SET session_table='unreviewed name'")
        db.commit()
        with self.assertRaises(ValueError):
            installation.adapters()

    def test_agent_profile_does_not_authorize_unmatched_hosts(self):
        db = self.initialize()
        db.execute("INSERT INTO private_remote_root VALUES('R1',1,'/fixture/work','demo-org/demo','fixture-host')")
        db.commit()
        record = dict(project_id=1,repository_id="R1",runtime_path="/fixture/work",
                      remote_url="https://github.com/demo-org/demo.git")
        self.assertTrue(git_remote_roots.matches(record,"fixture-host"))
        self.assertFalse(git_remote_roots.matches(record,"other-host"))
        for changes in (dict(project_archived=1),dict(runtime_path="/fixture/peer"),
                        dict(project_id=2),dict(remote_url="https://github.com/other/demo.git")):
            self.assertFalse(git_remote_roots.matches(dict(record, **changes), "fixture-host"))

    def test_private_provider_blocks_actions_and_missing_bridge_blocks_delivery(self):
        db = self.initialize()
        db.execute("""INSERT INTO private_installation
                    (singleton,github_owner,repository,branch,ssh_alias,bridge_path,source_revision)
                    VALUES(1,'demo-org','demo','main','-option','../example.py',?)""", ("1"*40,))
        db.commit()
        with patch.object(git_cloud, "gh_api", return_value={"visibility":"private","private":True}) as api:
            self.assertIsNone(git_cloud.latest())
            api.assert_called_once_with("repos/demo-org/demo")
        with patch.object(prompt_transport.subprocess, "run") as process, self.assertRaises(RuntimeError):
            prompt_transport.remote({})
        process.assert_not_called()

    def test_input_paths_and_status_routes_require_owner_configuration(self):
        db = self.initialize()
        db.execute("INSERT INTO private_input_path VALUES(?, ?, 'archive', ?)",
                   ("demo", str(self.home / 'fixture'), "a"*40))
        db.execute("""INSERT INTO private_command_route
                   (kind,project,operation,source_revision) VALUES('mail','sample','read',?)""", ('1'*40,))
        db.commit()
        self.assertEqual(self.home/'fixture',installation.input_path("demo"))
        self.assertFalse(installation.matches_route("mail","sample","read"))
        db.execute("UPDATE private_command_route SET enabled=1")
        db.commit()
        self.assertTrue(installation.matches_route("mail","sample","read"))
        self.assertFalse(installation.matches_route("mail","other","read"))
        self.assertFalse(installation.matches_route("mail","sample","write"))


if __name__ == "__main__":
    unittest.main()
