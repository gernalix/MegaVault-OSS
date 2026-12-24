from __future__ import annotations

import importlib.util
import subprocess
import tempfile
import unittest
from unittest.mock import patch
from pathlib import Path

from ai import runtime_db

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("megavault_update", ROOT / "tools" / "megavault_update.py")
assert SPEC and SPEC.loader
updater = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(updater)


class CanonicalUpdateTests(unittest.TestCase):
    def test_reference_check_reuses_verified_revision_and_reports_blocker(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.assertEqual({"status": "not_installed"}, updater.check_protocol_references(root, "a" * 40))
            (root / "tools").mkdir()
            (root / "tools/protocol_resolver.py").write_text("# fixture")
            with patch.object(updater.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, '{"status":"PASS"}', '')) as run:
                self.assertEqual("PASS", updater.check_protocol_references(root, "a" * 40)["status"])
                command = run.call_args.args[0]
                self.assertIn("--verified-sha", command)
                self.assertIn("a" * 40, command)
                self.assertEqual("check", command[command.index("a" * 40) + 1])
            with patch.object(updater.subprocess, "run", return_value=subprocess.CompletedProcess([], 2, '{"status":"BLOCKED","reason":"consumer_reference_drift"}', '')):
                with self.assertRaisesRegex(updater.UpdateBlocked, "consumer_reference_drift"):
                    updater.check_protocol_references(root, "a" * 40)

    def test_snapshot_cannot_revert_nv_adoption(self):
        import sqlite3
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);live=root/'megavault.sqlite';incoming=root/'incoming.sqlite'
            for path,source in ((live,'NV.txt'),(incoming,'integrated_sha')):
                with sqlite3.connect(path) as c:
                    c.executescript("CREATE TABLE prompt_codex(id INTEGER PRIMARY KEY AUTOINCREMENT);"
                        "CREATE TABLE git_history(event_id TEXT);"
                        "CREATE TABLE git_version_events(project_id INTEGER,sha TEXT);"
                        "CREATE TABLE projects(project_id INTEGER,versione INTEGER,git_version_source TEXT);")
                    c.execute('INSERT INTO projects VALUES(1,3,?)',(source,))
            with patch.object(updater.subprocess,'run',return_value=subprocess.CompletedProcess([],0,incoming.read_bytes(),b'')):
                with self.assertRaisesRegex(updater.UpdateBlocked,'regresses_nv_adoption'):
                    updater.guard_prompt_snapshot(root)

    def git(self, repo: Path | None, *args: str) -> subprocess.CompletedProcess[str]:
        command = ["git"]
        if repo is not None:
            command += ["-C", str(repo)]
        command += list(args)
        return subprocess.run(command, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True)

    def fixture(self) -> tuple[tempfile.TemporaryDirectory[str], Path, Path]:
        temporary = tempfile.TemporaryDirectory()
        root = Path(temporary.name)
        bare = root / "remote.git"
        seed = root / "seed"
        local = root / "canonical"
        self.git(None, "init", "--bare", "--initial-branch=master", str(bare))
        self.git(None, "clone", str(bare), str(seed))
        self.git(seed, "config", "user.email", "test@example.invalid")
        self.git(seed, "config", "user.name", "Test")
        (seed / "megavault.py").write_text("print('VALIDATE=PASS')\n", encoding="utf-8")
        import sqlite3

        sqlite3.connect(seed / "megavault.sqlite").close()
        self.git(seed, "add", ".")
        self.git(seed, "commit", "-m", "seed")
        self.git(seed, "push", "origin", "master")
        self.git(None, "clone", str(bare), str(local))
        return temporary, seed, local

    def test_dirty_state_blocks_before_fetch_or_mutation(self) -> None:
        temporary, _seed, local = self.fixture()
        self.addCleanup(temporary.cleanup)
        before = self.git(local, "rev-parse", "HEAD").stdout.strip()
        (local / "dirty.txt").write_text("preserve\n", encoding="utf-8")
        with self.assertRaisesRegex(updater.UpdateBlocked, "dirty_worktree"):
            updater.update(local, expected_repo=local)
        self.assertEqual(before, self.git(local, "rev-parse", "HEAD").stdout.strip())
        self.assertEqual("preserve\n", (local / "dirty.txt").read_text(encoding="utf-8"))

    def test_remote_database_cannot_forget_prompt_ids(self):
        import sqlite3
        from ai.prompt_codex import Registry
        temporary, seed, local = self.fixture(); self.addCleanup(temporary.cleanup)
        with sqlite3.connect(seed/"megavault.sqlite") as c:
            c.executescript("CREATE TABLE projects(project_id INTEGER PRIMARY KEY); INSERT INTO projects VALUES(23)")
        registry=Registry(seed/"megavault.sqlite"); registry.migrate()
        registry.create(dict(request_key="one",project_id=23,title="t",human_description='Esegue il lavoro descritto nel prompt di questa verifica.',prompt_body="body",is_goal=True,model="gpt-6",reasoning="medium",megavault_mode="STRICT"))
        self.git(seed,"add","megavault.sqlite"); self.git(seed,"commit","-m","registered"); self.git(seed,"push","origin","master")
        updater.update(local,expected_repo=local)
        with sqlite3.connect(seed/"megavault.sqlite") as c:
            c.execute("DROP TRIGGER prompt_codex_no_delete")
            c.execute("DELETE FROM prompt_codex_pending_fields")
            c.execute("DELETE FROM prompt_codex")
        self.git(seed,"add","megavault.sqlite"); self.git(seed,"commit","-m","stale"); self.git(seed,"push","origin","master")
        with self.assertRaisesRegex(updater.UpdateBlocked,"loses_reserved_prompt"):
            updater.update(local,expected_repo=local)
        self.assertEqual(Registry(local/"megavault.sqlite").show("P1")["prompt_id"],"P1")

    def test_remote_snapshot_preserves_git_history_and_versions(self):
        import sqlite3
        from ai.prompt_codex import Registry
        from ai.git_purity_store import migrate, version_event
        temporary, seed, local = self.fixture(); self.addCleanup(temporary.cleanup)
        with sqlite3.connect(seed/'megavault.sqlite') as c:
            c.executescript("CREATE TABLE projects(project_id INTEGER PRIMARY KEY,slug TEXT,name TEXT,archived INTEGER DEFAULT 0); INSERT INTO projects VALUES(23,'megavault','MegaVault',0); CREATE TABLE project_aliases(alias TEXT PRIMARY KEY,project_id INTEGER REFERENCES projects); CREATE TABLE hosts(host_id TEXT PRIMARY KEY,name TEXT); CREATE TABLE repositories(repository_id TEXT PRIMARY KEY,project_id INTEGER REFERENCES projects,host_id TEXT REFERENCES hosts)")
        Registry(seed/'megavault.sqlite').migrate(); migrate(seed/'megavault.sqlite')
        version_event(seed/'megavault.sqlite',23,'a'*40,'verified-test')
        with sqlite3.connect(seed/'megavault.sqlite') as c:
            c.execute("INSERT INTO git_history(event_id,timestamp_utc,actor,command_json,origin,coverage) VALUES('one','2026-01-01T00:00:00+00:00','test','[]','trace2','test')")
        self.git(seed,'add','megavault.sqlite'); self.git(seed,'commit','-m','Git state'); self.git(seed,'push','origin','master')
        updater.update(local,expected_repo=local)
        preserved=(local/'megavault.sqlite').read_bytes()
        with sqlite3.connect(seed/'megavault.sqlite') as c:
            c.execute('DROP TRIGGER git_history_no_delete'); c.execute('DELETE FROM git_history')
        self.git(seed,'add','megavault.sqlite'); self.git(seed,'commit','-m','stale history'); self.git(seed,'push','origin','master')
        with self.assertRaisesRegex(updater.UpdateBlocked,'regresses_git_event'):updater.update(local,expected_repo=local)
        self.assertEqual((local/'megavault.sqlite').read_bytes(),preserved)
        (seed/'megavault.sqlite').write_bytes(preserved)
        with sqlite3.connect(seed/'megavault.sqlite') as c:c.execute('UPDATE projects SET versione=1 WHERE project_id=23')
        self.git(seed,'add','megavault.sqlite'); self.git(seed,'commit','-m','stale version'); self.git(seed,'push','origin','master')
        with self.assertRaisesRegex(updater.UpdateBlocked,'regresses_project_version'):updater.update(local,expected_repo=local)
        self.assertEqual((local/'megavault.sqlite').read_bytes(),preserved)

    def test_exact_integrated_database_cutover(self):
        import sqlite3
        temporary, seed, local = self.fixture(); self.addCleanup(temporary.cleanup)
        with sqlite3.connect(seed/"megavault.sqlite") as c: c.execute("CREATE TABLE prompts(id INTEGER)")
        self.git(seed,"add","megavault.sqlite"); self.git(seed,"commit","-m","schema"); self.git(seed,"push","origin","master")
        (local/"megavault.sqlite").write_bytes((seed/"megavault.sqlite").read_bytes())
        self.assertEqual(updater.update(local,expected_repo=local,integrated_prompt_snapshot=True)["status"],"PASS")

    def test_explicit_untracked_preservation(self):
        temporary, seed, local = self.fixture()
        self.addCleanup(temporary.cleanup)
        (local / "reports").mkdir()
        (local / "reports" / "result.txt").write_text("preserve")
        (seed / "new.txt").write_text("new")
        self.git(seed,"add","new.txt"); self.git(seed,"commit","-m","new"); self.git(seed,"push","origin","master")
        self.assertEqual(updater.update(local,expected_repo=local,preserve_untracked=True)["status"],"PASS")
        self.assertEqual((local/"reports"/"result.txt").read_text(),"preserve")

    def test_preservation_mode_rejects_other_untracked_code(self):
        temporary, _seed, local = self.fixture()
        self.addCleanup(temporary.cleanup)
        (local / "tools").mkdir()
        (local / "tools" / "other.py").write_text("# preserve but block update\n")
        with self.assertRaisesRegex(updater.UpdateBlocked, "unexpected_untracked:tools/other.py"):
            updater.update(local, expected_repo=local, preserve_untracked=True)

    def test_clean_checkout_fast_forwards_and_validates(self) -> None:
        temporary, seed, local = self.fixture()
        self.addCleanup(temporary.cleanup)
        (seed / "next.txt").write_text("next\n", encoding="utf-8")
        self.git(seed, "add", "next.txt")
        self.git(seed, "commit", "-m", "next")
        self.git(seed, "push", "origin", "master")
        result = updater.update(local, expected_repo=local)
        self.assertEqual("PASS", result["status"])
        self.assertEqual("true", result["changed"])
        self.assertEqual(
            self.git(seed, "rev-parse", "HEAD").stdout.strip(),
            self.git(local, "rev-parse", "HEAD").stdout.strip(),
        )

    def test_runtime_cutover_preserves_inode_and_is_idempotent(self) -> None:
        import sqlite3
        from contextlib import closing
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            repo = root / "repo"
            runtime = root / "runtime" / "megavault.sqlite"
            backup = root / "backup.sqlite"
            repo.mkdir()
            source = repo / "megavault.sqlite"
            with closing(sqlite3.connect(source)) as conn:
                conn.executescript(
                    "PRAGMA foreign_keys=ON;"
                    "CREATE TABLE parent(id INTEGER PRIMARY KEY);"
                    "CREATE TABLE child(id INTEGER PRIMARY KEY,parent_id INTEGER REFERENCES parent);"
                    "INSERT INTO parent VALUES(49); INSERT INTO child VALUES(1,49);"
                )
                with closing(sqlite3.connect(backup)) as saved:
                    conn.backup(saved)
            inode = source.stat().st_ino
            with patch.object(runtime_db, "CANONICAL_REPO", repo), \
                 patch.object(runtime_db, "COMPATIBILITY_DB", source), \
                 patch.object(runtime_db, "RUNTIME_DIR", runtime.parent), \
                 patch.object(runtime_db, "RUNTIME_DB", runtime):
                first = runtime_db.cutover_runtime_database(backup=backup)
                second = runtime_db.cutover_runtime_database(backup=backup)
            self.assertEqual("true", first["changed"])
            self.assertEqual("false", second["changed"])
            self.assertTrue(source.is_symlink())
            self.assertTrue(source.samefile(runtime))
            self.assertEqual(inode, runtime.stat().st_ino)
            with sqlite3.connect(source) as conn:
                self.assertEqual(49, conn.execute("SELECT parent_id FROM child").fetchone()[0])
                self.assertEqual("ok", conn.execute("PRAGMA integrity_check").fetchone()[0])
                self.assertEqual([], conn.execute("PRAGMA foreign_key_check").fetchall())

    def test_runtime_cutover_recovers_after_rename_interruption(self) -> None:
        import sqlite3
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            repo = root / "repo"
            runtime = root / "runtime" / "megavault.sqlite"
            backup = root / "backup.sqlite"
            repo.mkdir(); runtime.parent.mkdir()
            source = repo / "megavault.sqlite"
            sqlite3.connect(source).close()
            sqlite3.connect(backup).close()
            source.replace(runtime)
            with patch.object(runtime_db, "CANONICAL_REPO", repo), \
                 patch.object(runtime_db, "COMPATIBILITY_DB", source), \
                 patch.object(runtime_db, "RUNTIME_DIR", runtime.parent), \
                 patch.object(runtime_db, "RUNTIME_DB", runtime):
                result = runtime_db.cutover_runtime_database(backup=backup)
            self.assertEqual("true", result["changed"])
            self.assertTrue(source.samefile(runtime))

    def test_runtime_cutover_blocks_an_open_legacy_handle(self) -> None:
        import sqlite3
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            repo = root / "repo"
            runtime = root / "runtime" / "megavault.sqlite"
            backup = root / "backup.sqlite"
            repo.mkdir()
            source = repo / "megavault.sqlite"
            sqlite3.connect(source).close()
            sqlite3.connect(backup).close()
            holder = sqlite3.connect(source)
            try:
                with patch.object(runtime_db, "CANONICAL_REPO", repo), \
                     patch.object(runtime_db, "COMPATIBILITY_DB", source), \
                     patch.object(runtime_db, "RUNTIME_DIR", runtime.parent), \
                     patch.object(runtime_db, "RUNTIME_DB", runtime):
                    with self.assertRaisesRegex(ValueError, "database_open_by_other_process"):
                        runtime_db.cutover_runtime_database(backup=backup)
            finally:
                holder.close()

    def test_runtime_database_is_untracked_and_future_updates_fast_forward(self) -> None:
        import sqlite3
        temporary, seed, local = self.fixture()
        self.addCleanup(temporary.cleanup)
        runtime = local.parent / "runtime.sqlite"
        backup = local.parent / "backup.sqlite"
        with sqlite3.connect(local / "megavault.sqlite") as source, sqlite3.connect(backup) as saved:
            source.backup(saved)
        (local / "megavault.sqlite").replace(runtime)
        (local / "megavault.sqlite").symlink_to(runtime)
        self.git(seed, "rm", "megavault.sqlite")
        (seed / ".gitignore").write_text("/megavault.sqlite\n", encoding="utf-8")
        self.git(seed, "add", ".gitignore")
        self.git(seed, "commit", "-m", "Separate runtime database")
        self.git(seed, "push", "origin", "master")
        with patch.object(updater, "CANONICAL_REPO", local), \
             patch.object(updater, "RUNTIME_DB", runtime):
            result = updater.update(
                local,
                expected_repo=local,
                preserve_untracked=True,
                runtime_db_cutover=True,
            )
            self.assertEqual("PASS", result["status"])
            with sqlite3.connect(local / "megavault.sqlite") as conn:
                conn.execute("CREATE TABLE runtime_write(id INTEGER)")
                conn.execute("INSERT INTO runtime_write VALUES(49)")
            self.assertEqual("", self.git(local, "status", "--porcelain").stdout)
            (seed / "next.txt").write_text("next\n", encoding="utf-8")
            self.git(seed, "add", "next.txt")
            self.git(seed, "commit", "-m", "Future code update")
            self.git(seed, "push", "origin", "master")
            self.assertEqual("PASS", updater.update(local, expected_repo=local)["status"])
        self.assertEqual(49, sqlite3.connect(runtime).execute("SELECT id FROM runtime_write").fetchone()[0])
        self.assertTrue((local / "megavault.sqlite").samefile(runtime))

    def test_incoming_snapshot_must_preserve_authored_descriptions(self):
        import sqlite3
        from ai.prompt_codex import Registry
        temporary,seed,local=self.fixture();self.addCleanup(temporary.cleanup)
        with sqlite3.connect(seed/'megavault.sqlite') as c:
            c.executescript('CREATE TABLE projects(project_id INTEGER PRIMARY KEY); INSERT INTO projects VALUES(23)')
        registry=Registry(seed/'megavault.sqlite');registry.migrate()
        registry.create(dict(request_key='described',project_id=23,title='Test',prompt_body='Precise prompt body',human_description='Verifica il comportamento previsto senza cambiare i dati.',is_goal=False,model='gpt-6',reasoning='medium',megavault_mode='STRICT'))
        self.git(seed,'add','megavault.sqlite');self.git(seed,'commit','-m','authored description');self.git(seed,'push','origin','master')
        updater.update(local,expected_repo=local)
        with sqlite3.connect(seed/'megavault.sqlite') as c:c.execute('DROP TABLE prompt_codex_descriptions')
        self.git(seed,'add','megavault.sqlite');self.git(seed,'commit','-m','lost description');self.git(seed,'push','origin','master')
        with self.assertRaisesRegex(updater.UpdateBlocked,'loses_description_schema'):updater.update(local,expected_repo=local)


if __name__ == "__main__":
    unittest.main()
