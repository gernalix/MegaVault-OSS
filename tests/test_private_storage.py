from contextlib import closing
import os
from pathlib import Path
import sqlite3
import stat
from tempfile import TemporaryDirectory
import unittest

from ai import private_storage as storage


class ProjectStorageTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.db = self.root / "private #?.sqlite"
        self.snap = self.root / "data" / "backups"
        self.db.touch(mode=0o600)
        with closing(sqlite3.connect(self.db)) as db:
            db.executescript("""
                PRAGMA user_version=11;
                CREATE TABLE items(id INTEGER PRIMARY KEY, label TEXT);
                INSERT INTO items VALUES(1, 'fixture');
            """)

    def test_backup_captures_wal_and_preserves_old_copy(self):
        original = storage.backup(self.db, self.snap)
        before = original.read_bytes()
        with closing(sqlite3.connect(self.db)) as owner:
            owner.execute("PRAGMA journal_mode=WAL")
            owner.execute("INSERT INTO items VALUES(2, 'new')")
            owner.commit()
            self.assertTrue(Path(str(self.db) + "-wal").exists())
            second = storage.backup(self.db, self.snap)
        self.assertNotEqual(original, second)
        self.assertEqual(original.read_bytes(), before)
        self.assertEqual(stat.S_IMODE(self.snap.parent.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(self.snap.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(second.stat().st_mode), 0o600)
        with closing(sqlite3.connect(second)) as db:
            self.assertEqual(db.execute("PRAGMA user_version").fetchone(), (11,))
            self.assertEqual(db.execute("SELECT id FROM items ORDER BY id").fetchall(), [(1,), (2,)])

    def test_locked_backup_additive_commit_and_rollback(self):
        with storage.migration(self.db, self.snap) as db:
            db.execute("CREATE TABLE annotations(id INTEGER PRIMARY KEY REFERENCES items(id))")
            db.execute("INSERT INTO annotations VALUES(1)")
            with closing(sqlite3.connect(self.db, timeout=0)) as other:
                with self.assertRaises(sqlite3.OperationalError):
                    other.execute("BEGIN IMMEDIATE")
        with closing(sqlite3.connect(next(self.snap.iterdir()))) as old:
            self.assertFalse(old.execute("SELECT name FROM sqlite_schema WHERE name='annotations'").fetchall())
        with self.assertRaises(sqlite3.IntegrityError):
            with storage.migration(self.db, self.snap) as db:
                db.execute("UPDATE items SET label='rolled back'")
                db.execute("INSERT INTO annotations VALUES(2)")
        with closing(sqlite3.connect(self.db)) as live:
            self.assertEqual(live.execute("SELECT * FROM items").fetchall(), [(1, 'fixture')])
            self.assertEqual(live.execute("SELECT * FROM annotations").fetchall(), [(1,)])
            self.assertEqual(live.execute("PRAGMA user_version").fetchone(), (11,))

    def test_invalid_source_stops_before_writing(self):
        with closing(sqlite3.connect(self.db)) as db:
            db.executescript("CREATE TABLE refs(id REFERENCES items(id)); INSERT INTO refs VALUES(3);")
        with self.assertRaises(ValueError):
            with storage.migration(self.db, self.snap):
                self.fail("body must not run")
        self.assertEqual(list(self.snap.iterdir()), [])

    def test_early_commit_and_destructive_operations_are_refused(self):
        for command in ("COMMIT", "DROP TABLE items", "DELETE FROM items", "ATTACH ':memory:' AS extra",
                        "PRAGMA user_version=99"):
            with self.subTest(command=command), self.assertRaises(sqlite3.DatabaseError):
                with storage.migration(self.db, self.snap) as db:
                    db.execute(command)

    def test_paths_reject_shared_directories_links_and_repositories(self):
        shared = self.root / "shared"
        shared.mkdir()
        shared.chmod(0o755)
        with self.assertRaises(PermissionError):
            storage.private_dir(shared)
        self.assertEqual(stat.S_IMODE(shared.stat().st_mode), 0o755)
        for marker in ("dir", "file"):
            tree = self.root / marker
            tree.mkdir()
            dot = tree / ".git"
            dot.mkdir() if marker == "dir" else dot.touch()
            with self.assertRaises(ValueError):
                storage.backup(self.db, tree / "state")
            self.assertFalse((tree / "state").exists())
        link = self.root / "link"
        link.symlink_to(shared, target_is_directory=True)
        with self.assertRaises(ValueError):
            storage.private_dir(link / "state")
        with self.assertRaises(ValueError):
            storage.private_dir(self.root / ".." / "escape")
        self.db.chmod(0o644)
        with self.assertRaises(PermissionError):
            storage.backup(self.db, self.snap)
        self.db.chmod(0o600)
        os.link(self.db, self.root / "alias")
        with self.assertRaises(PermissionError):
            storage.backup(self.db, self.snap)
