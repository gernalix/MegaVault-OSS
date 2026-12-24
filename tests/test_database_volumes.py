"""Filesystem, interruption and registry invariants on synthetic sources."""

import os
import shutil
import sqlite3
import tempfile
import time
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from ai import database_inventory as inv, database_volumes as volumes


class VolumeTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        self.root = self.directory / "volume"
        self.root.mkdir()
        self.cache = self.directory / "headers"
        self.cache.mkdir()
        self.volume = volumes.Volume("a", str(self.root))
        self.conn = sqlite3.connect(self.directory / "registry")
        self.addCleanup(self.conn.close)
        self.conn.executescript("""
            PRAGMA foreign_keys=ON;
            CREATE TABLE projects(project_id INTEGER PRIMARY KEY, slug TEXT, name TEXT);
            CREATE TABLE repositories(repository_id TEXT PRIMARY KEY, project_id INTEGER, host_id TEXT,
                worktree_path TEXT, remote_url TEXT, canonical INTEGER,location TEXT,
                kind TEXT, branch TEXT, head TEXT, status TEXT, runtime_path TEXT);
            CREATE TABLE hosts(host_id TEXT PRIMARY KEY, name TEXT, kind TEXT, os TEXT);
            INSERT INTO hosts(host_id) VALUES('H0001'),('H0002');
            INSERT INTO projects VALUES(1,'example','Example');
        """)
        self.conn.execute("INSERT INTO repositories(repository_id,project_id,worktree_path) VALUES ('R1',1,?)",
                          (str(self.root / "project"),))
        inv.ensure_schema(self.conn)
        self.conn.commit()

    def create(self, name):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        with closing(sqlite3.connect(path)) as db:
            db.execute("CREATE TABLE sample(id INTEGER)")
        return path

    def reconcile(self, mounted=None):
        return volumes.reconcile(self.conn, self.cache, complete=True, verify_mounts=lambda: mounted or [self.volume])

    def records(self):
        return {r[0]: r[1:] for r in self.conn.execute(
            "SELECT db_name,status,classification,duplicate_kind,project_id,repository_id FROM database_inventory")}

    def test_signatures_privacy_ownership_and_duplicates(self):
        path = self.create("project/data")
        alias = self.root / "linked"
        os.link(path, alias)
        backup = self.root / "data.bak"
        shutil.copyfile(path, backup)
        self.create(".config/google-chrome/Default/History")
        self.create("tests/result")
        self.create(".cache/cache")
        self.create("artifacts/old")
        (self.root / "opaque.sqlcipher").write_bytes(b"X" * 512)
        (self.root / "empty.sqlite").touch()
        (self.root / "symlink").symlink_to(path)
        os.mkfifo(self.root / "pipe")
        report = self.reconcile()
        records = self.records()
        self.assertEqual(7, report["statuses"]["present"])
        self.assertEqual((1, "R1"), records["data"][-2:])
        self.assertEqual("browser", records["History"][1])
        self.assertEqual("test", records["result"][1])
        self.assertEqual("cache", records["cache"][1])
        self.assertEqual("backup", records["data.bak"][1])
        self.assertEqual("historical", records["old"][1])
        self.assertEqual("opaque", records["opaque.sqlcipher"][0])
        self.assertEqual("too_small", records["empty.sqlite"][0])
        self.assertNotIn("symlink", records)
        self.assertIn("inode", [r[2] for r in records.values()])
        self.assertEqual("sha256", records["data.bak"][2])
        self.assertEqual((0, 0), self.conn.execute(
            "SELECT sum(datasette_expose),sum(sync_to_oracle) FROM database_inventory").fetchone())
        self.assertEqual([], self.conn.execute("PRAGMA foreign_key_check").fetchall())
        self.assertEqual(0, self.reconcile()["hash_bytes"])
        self.assertEqual(records, self.records())
        self.assertEqual(("ok",), self.conn.execute("PRAGMA integrity_check").fetchone())

    def test_resume_uses_component_order_and_skips_nested_mounts(self):
        for name in ("alpha/a", "alpha/a!", "alpha/n/x", "alpha/n/y", "alpha/z",
                     "alpha.sqlite", "nested/untouched", "Z", "last"):
            self.create(name)
        volume = volumes.Volume("a", str(self.root), frozenset({str(self.root / "nested")}))
        found = []
        cursor = ""
        for _ in range(12):
            cursor, counts = volumes.scan(volume, self.cache, after=cursor, deadline=0,
                                         on_match=lambda p, *_: found.append(p))
            if not cursor:
                break
        self.assertFalse(cursor)
        self.assertEqual(8, len(set(found)))
        self.assertEqual(8, len(found))
        self.assertFalse(any("untouched" in name for name in found))

    def test_incremental_negative_change_corruption_and_deleted_path(self):
        path = self.root / "binary"
        path.write_bytes(b"NOT SQLITE" * 50)
        self.reconcile()
        self.assertEqual(1, self.reconcile()["scan"]["negative_hits"])
        cache = next(self.cache.glob("*.headers"))
        self.assertEqual(0o600, cache.stat().st_mode & 0o777)
        self.assertNotIn(b"binary", cache.read_bytes())
        cache.write_bytes(b"invalid")
        self.assertEqual(1, self.reconcile()["scan"]["probes"])
        path.unlink()
        self.create("binary")
        self.assertEqual("present", self.reconcile()["statuses"].popitem()[0])
        path.unlink()
        self.reconcile()
        self.assertEqual("missing", self.records()["binary"][0])

    def test_hash_budget_reaches_small_backups_before_large_copies(self):
        large = self.create("a")
        with closing(sqlite3.connect(large)) as writer:
            writer.execute("CREATE TABLE payload(bytes BLOB)")
            writer.execute("INSERT INTO payload VALUES(zeroblob(24576))")
            writer.commit()
        shutil.copyfile(large, self.root / "b")
        small = self.create("data")
        shutil.copyfile(small, self.root / "backup")
        with patch.object(volumes, "duplicates", return_value=0):
            self.reconcile()
        budget = large.stat().st_size
        self.assertGreater(budget, 2 * small.stat().st_size)
        used = volumes.duplicates(self.conn, budget, float("inf"), [self.volume])
        self.assertEqual(2 * small.stat().st_size, used)
        self.assertEqual("sha256", self.records()["backup"][2])
        self.assertIsNone(self.records()["b"][2])

    def test_missing_mount_and_unreadable_are_distinct(self):
        path = self.create("secret.sqlite")
        self.reconcile()
        other = self.directory / "other"
        other.mkdir()
        self.reconcile([volumes.Volume("b", str(other))])
        self.assertEqual("offline", self.records()[path.name][0])
        real = os.open

        def denied(name, *args, **kwargs):
            if str(name) == str(path):
                raise PermissionError
            return real(name, *args, **kwargs)

        with patch.object(volumes.os, "open", side_effect=denied):
            self.reconcile()
            self.assertEqual("unreadable", self.records()[path.name][0])
        self.reconcile()
        self.assertEqual("present", self.records()[path.name][0])
        inv.reconcile(self.conn, [other])
        self.assertEqual("present", self.records()[path.name][0])

    def test_no_write_lock_during_scan_and_abort_on_mount_change(self):
        self.create("file")
        def verify():
            with closing(sqlite3.connect(self.directory / "registry", timeout=0)) as writer:
                writer.execute("BEGIN IMMEDIATE")
            return [self.volume] if not hasattr(verify, "seen") else []
        original = volumes.scan
        def scanning(*args, **kwargs):
            verify.seen = True
            return original(*args, **kwargs)
        with patch.object(volumes, "scan", side_effect=scanning), self.assertRaisesRegex(OSError, "mount_changed"):
            volumes.reconcile(self.conn, self.cache, verify_mounts=verify)
        self.assertEqual({}, self.records())

    def test_wal_changes_invalidate_dedup_and_private_selection_is_preserved(self):
        path = self.create("file")
        other = self.root / "file.bak"
        shutil.copyfile(path, other)
        self.reconcile()
        self.assertEqual("sha256", self.records()[other.name][2])
        self.conn.execute("UPDATE database_inventory SET datasette_expose=1 WHERE db_name='file'")
        self.conn.commit()
        Path(str(other) + "-wal").write_bytes(b"Y" * 32)
        self.reconcile()
        self.assertIsNone(self.records()[other.name][2])
        self.assertEqual((1,), self.conn.execute("SELECT sum(datasette_expose) FROM database_inventory").fetchone())

    def test_only_fedora_system_filesystems_are_eligible(self):
        user = Path("/", "home", "fixture")
        def mount(source, device):
            return {"source": source, "maj:min": device, "uuid": device, "fsroot": "/"}
        mounts = {
            "/": mount("/dev/system", "0:1"), "/home": mount("/dev/system", "0:1"),
            "/boot": mount("/dev/boot", "1:2"), "/boot/efi": mount("/dev/foreign", "2:4"),
            str(user / "attached"): mount("/dev/foreign", "2:4"),
            "/srv/bind": mount("/dev/system", "0:1"),
            "/opt/network": mount("server:/remote", "0:2"),
        }
        def devices(source):
            return {"other" if source == "/dev/foreign" else "internal"}
        eligible = volumes.system_volumes(mounts, devices)
        self.assertEqual({"/", "/boot", "/home"}, {v.root for v in eligible})
        for path in ("/mnt/old/file", "/media/file", "/run/media/example/file",
                     str(user / "attached/file"), "/opt/network/History", "/boot/efi/History",
                     "/srv/bind/file", str(Path("/home") / ".." / "mnt/file")):
            self.assertIsNone(volumes._volume_for(path, eligible))
        self.assertEqual("/home", volumes._volume_for(str(user / "data"), eligible).root)
        self.assertRaises(OSError, volumes.system_volumes, {})

    def test_existing_out_of_scope_paths_are_never_probed_or_changed(self):
        path = self.create("attached/archive")
        self.conn.execute("""INSERT INTO database_inventory
            (inventory_id,host_id,db_name,source_path,classification,status,declared)
            VALUES('legacy','H0001','archive',?,'historical','unverified',1)""", (str(path),))
        self.conn.commit()
        original = volumes._refresh
        with patch.object(volumes, "_refresh", wraps=original) as refresh:
            self.reconcile([volumes.Volume("vol", str(self.root), frozenset({str(path.parent)}))])
            refresh.assert_not_called()
        self.assertEqual("unverified", self.records()["archive"][0])

    def test_flat_cache_preserves_keys_and_fails_closed_after_corruption(self):
        cache = self.cache / "test.headers"
        with patch.object(volumes.VolumeHeaders, "threshold", 2):
            for name in ("alpha", "beta", "gamma"):
                (self.root / name).write_bytes(b"not sqlite" * 100)
            volumes.scan(volumes.Volume("test", str(self.root)), self.cache)
            packed = cache.with_suffix(".buckets")
            self.assertTrue(packed.is_file())
            _, counts = volumes.scan(volumes.Volume("test", str(self.root)), self.cache)
            self.assertEqual(3, counts["negative_hits"])
            with packed.open("r+b") as file:
                file.seek(-5, 2)
                file.truncate()
            _, counts = volumes.scan(volumes.Volume("test", str(self.root)), self.cache)
            self.assertEqual(3, counts["probes"])

    def test_registered_parent_link_cannot_escape_the_system_disk(self):
        source = self.create("original/data")
        self.reconcile()
        outside = self.directory / "detached"
        source.parent.rename(outside)
        source.parent.symlink_to(outside, target_is_directory=True)
        self.conn.execute("UPDATE database_inventory SET declared=1")
        self.conn.commit()
        original = volumes.version

        def guarded(path):
            self.assertNotEqual(path, str(source))
            self.assertFalse(path.startswith(str(outside)))
            return original(path)

        with patch.object(volumes, "version", side_effect=guarded):
            self.reconcile()
        self.assertEqual("excluded_link", self.records()["data"][0])
        link = self.root / "compatibility"
        local = self.create("runtime/data")
        link.symlink_to(local)
        self.assertEqual(str(local), volumes.checked_path(str(link), [self.volume], allow_link=True))
        link.unlink()
        link.symlink_to(outside / "data")
        self.assertIsNone(volumes.checked_path(str(link), [self.volume], allow_link=True))

    def test_slice_keeps_unseen_rows_and_resumes(self):
        self.create("aa/data")
        self.create("zz/last")
        self.reconcile()
        volume = self.volume
        volumes.slice_volume(self.conn, volume, [volume], self.cache, 0,
                             verify_mounts=lambda: [volume])
        cursor = self.conn.execute("SELECT cursor FROM database_inventory_volumes").fetchone()[0]
        self.assertEqual("aa/data", cursor)
        self.assertEqual("present", self.records()["last"][0])
        (self.root/"aa/data").unlink()
        result = self.reconcile()
        self.assertEqual("missing", self.records()["data"][0])
        self.assertEqual(1, result["scan"]["positive_hits"])

    def test_bad_header_is_not_a_usable_database(self):
        (self.root / "bad").write_bytes(inv.SQLITE_HEADER + b"Y"*4096)
        self.reconcile()
        self.assertEqual("invalid_header", self.records()["bad"][0])

    def test_timer_reuses_the_accepted_scope_without_revisiting_legacy_roots(self):
        self.create("found")
        self.conn.close()
        db = self.directory / "registry"
        def execute(c, folder, **kwargs):
            return actual(c, folder, verify_mounts=lambda: [self.volume], **kwargs)
        actual = volumes.reconcile
        with (patch.object(inv, "RECONCILE_LOCK", self.directory/"lock"),
              patch.object(volumes, "reconcile", side_effect=execute),
              patch.object(inv, "_collect_reconciliation_snapshot", side_effect=AssertionError)):
            self.assertEqual(0, inv.dispatch(["database-inventory-reconcile", "--fedora"], db_path=db))
            self.assertEqual(0, inv.dispatch(["database-inventory-reconcile"], db_path=db))
