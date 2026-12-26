import errno
import fcntl
import os
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT))
from ai import database_inventory  # noqa: E402


class DatabaseInventoryTests(unittest.TestCase):
    def consultation_paths(self, conn):
        from ai import installation
        if not conn.in_transaction:
            conn.execute("BEGIN")
        installation.create_tables(conn)
        rules = [
            ("/fixture/projects/example/roadmap.sqlite", "exact", "selected", "example/roadmap", "[]", None, None),
            ("fixture/state/events.sqlite", "suffix", "selected", None, "[]", None, None),
            ("raw-sample.db", "basename", "excluded", None, None, None, "Raw data"),
            ("/fixture/cache/unknown.db", "exact", "blocked", None, None, None, "Unknown owner"),
        ]
        conn.executemany("INSERT INTO private_consultation_rule VALUES(?,?,?,?,?,?,?)", rules)
        return [r[0] for r in rules if r[1] == "exact" and r[2] == "selected"]

    def test_hourly_cache_only_reuses_unchanged_negative_headers(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "repo"
            root.mkdir()
            cache_path = root.parent / "negative.cache"
            first = root / "first"
            changed = root / "changed"
            known = root / "known"
            for path in (first, changed):
                path.write_bytes(b"x" * 16)
            known.write_bytes(database_inventory.SQLITE_HEADER)
            initial = database_inventory.NegativeHeaderCache(cache_path, "boot", 3600)
            self.assertEqual(database_inventory.discover_sqlite_files(root, initial), [known])
            self.assertEqual((initial.mode, initial.hits, initial.reads), ("full", 0, 3))
            self.assertTrue(initial.save())
            self.assertEqual(cache_path.stat().st_mode & 0o777, 0o600)

            original = changed.stat()
            replacement = root / "replacement"
            replacement.write_bytes(database_inventory.SQLITE_HEADER)
            os.utime(replacement, ns=(original.st_atime_ns, original.st_mtime_ns))
            os.replace(replacement, changed)
            new_db = root / "extensionless"
            new_db.write_bytes(database_inventory.SQLITE_HEADER)
            incremental = database_inventory.NegativeHeaderCache(cache_path, "boot", 4500)
            expected = [changed, new_db, known]
            self.assertEqual(database_inventory.discover_sqlite_files(root, incremental), expected)
            self.assertEqual((incremental.mode, incremental.hits, incremental.reads), ("incremental", 1, 3))

            for boot, timestamp in (("new-boot", 4500), ("boot", 7200)):
                with self.subTest(boot=boot, timestamp=timestamp):
                    full = database_inventory.NegativeHeaderCache(cache_path, boot, timestamp)
                    self.assertEqual(database_inventory.discover_sqlite_files(root, full), expected)
                    self.assertEqual((full.mode, full.hits, full.reads), ("full", 0, 4))

    def test_unreadable_files_and_corrupt_cache_do_not_hide_databases(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state = root / "cache"
            path = root / "unknown"
            path.write_bytes(database_inventory.SQLITE_HEADER)
            cache = database_inventory.NegativeHeaderCache(state, "boot", 100)
            with patch.object(database_inventory, "_matches_sqlite_header", side_effect=OSError):
                self.assertFalse(database_inventory.is_sqlite_file(path, cache=cache))
            self.assertTrue(database_inventory.is_sqlite_file(path, cache=cache))
            self.assertTrue(cache.save())
            with state.open("ab") as stream:
                stream.write(b"corrupt")
            recovered = database_inventory.NegativeHeaderCache(state, "boot", 101)
            self.assertEqual(recovered.mode, "full")
            self.assertTrue(database_inventory.is_sqlite_file(path, cache=recovered))
            self.assertTrue(recovered.save())
            self.assertEqual(database_inventory.NegativeHeaderCache(state, "boot", 102).mode, "incremental")

    def test_cached_header_probe_preserves_resident_pages(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "extensionless"
            for expected in (True, False):
                header = database_inventory.SQLITE_HEADER if expected else b"x" * 16
                path.write_bytes(header)
                def cached_read(fd, buffers, offset, flags):
                    buffers[0][:] = header
                    return len(header)
                with (patch.object(database_inventory.os, "RWF_NOWAIT", 8, create=True),
                      patch.object(database_inventory.os, "preadv", side_effect=cached_read, create=True),
                      patch.object(database_inventory.os, "posix_fadvise") as advice):
                    self.assertEqual(database_inventory.is_sqlite_file(path), expected)
                    advice.assert_not_called()

    def test_short_cold_and_unsupported_cache_probes_still_identify_databases(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "extensionless"
            path.write_bytes(database_inventory.SQLITE_HEADER)
            for result in (0, 8, BlockingIOError(errno.EAGAIN, "cold"),
                           OSError(errno.EOPNOTSUPP, "unsupported")):
                with (self.subTest(result=result),
                      patch.object(database_inventory.os, "RWF_NOWAIT", 8, create=True),
                      patch.object(database_inventory.os, "preadv", side_effect=[result], create=True),
                      patch.object(database_inventory.os, "posix_fadvise", side_effect=OSError)):
                    self.assertTrue(database_inventory.is_sqlite_file(path))

    def make_schema(self, path: Path) -> sqlite3.Connection:
        conn = sqlite3.connect(path)
        conn.executescript(
            """
            PRAGMA foreign_keys=ON;
            CREATE TABLE projects(
              project_id INTEGER PRIMARY KEY, slug TEXT UNIQUE, name TEXT NOT NULL
            );
            CREATE TABLE hosts(
              host_id TEXT PRIMARY KEY, name TEXT, kind TEXT, os TEXT
            );
            CREATE TABLE repositories(
              repository_id TEXT PRIMARY KEY,
              project_id INTEGER REFERENCES projects(project_id),
              host_id TEXT REFERENCES hosts(host_id),
              location TEXT, kind TEXT, branch TEXT, head TEXT, status TEXT,
              canonical INTEGER, worktree_path TEXT, remote_url TEXT, runtime_path TEXT
            );
            CREATE TABLE data_assets(
              data_asset_id TEXT PRIMARY KEY, project_id INTEGER, host_id TEXT,
              name TEXT, asset_type TEXT, path TEXT, status TEXT, notes TEXT
            );
            CREATE TABLE project_components(
              component_id INTEGER PRIMARY KEY, project_id INTEGER,
              component TEXT, type TEXT, path TEXT, purpose TEXT
            );
            INSERT INTO projects VALUES(1,'example','Example Project');
            INSERT INTO hosts VALUES('H0001','fedora','workstation','Fedora');
            INSERT INTO hosts VALUES('H0002','demo-host','server','Ubuntu');
            """
        )
        return conn

    def git(self, *args: str, cwd: Path | None = None) -> None:
        subprocess.run(["git", *args], cwd=cwd, check=True, stdout=subprocess.DEVNULL)

    def test_timestamped_download_is_historical(self):
        name = "registry-2026-01-02-1530.db"
        self.assertEqual(database_inventory.classify(f"Downloads/{name}"), "historical")
        self.assertEqual(database_inventory.classify("Downloads/registry.db"), "derived")
        self.assertEqual(database_inventory.classify(f"data/{name}"), "derived")

    def test_signature_detection_ignores_extension(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            real = root / "state.binary"
            with sqlite3.connect(real) as conn:
                conn.execute("create table sample(id integer)")
            fake = root / "fake.sqlite"
            fake.write_text("not sqlite", encoding="utf-8")
            self.assertTrue(database_inventory.is_sqlite_file(real))
            self.assertFalse(database_inventory.is_sqlite_file(fake))

    def test_git_discovery_deduplicates_clones_by_origin(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            origin = root / "origin.git"
            self.git("init", "--bare", str(origin))
            self.git("clone", str(origin), str(root / "clone-a"))
            self.git("clone", str(origin), str(root / "clone-b"))
            repos = database_inventory.discover_git_repositories([root])
            self.assertEqual(1, len(repos))
            self.assertEqual(str((root / "clone-a").resolve()), repos[0]["path"])

    def test_legacy_migration_retires_duplicates_and_preserves_remote(self):
        with tempfile.TemporaryDirectory() as tmp:
            conn = self.make_schema(Path(tmp) / "inventory.sqlite")
            self.addCleanup(conn.close)
            conn.execute(
                "INSERT INTO data_assets VALUES(?,?,?,?,?,?,?,?)",
                ("DATA1", 1, "H0002", "runtime.db", "sqlite_runtime_datasette",
                 "/srv/runtime/runtime.db", "active", "canonical runtime"),
            )
            conn.execute(
                "INSERT INTO project_components VALUES(?,?,?,?,?,?)",
                (7, 1, "database", "sqlite_database", "/mnt/data/app.sqlite", "canonical"),
            )
            migrated = database_inventory.migrate_legacy_inventory(conn)
            self.assertEqual(2, migrated)
            self.assertEqual(0, conn.execute("select count(*) from data_assets").fetchone()[0])
            self.assertEqual(0, conn.execute("select count(*) from project_components").fetchone()[0])
            rows = conn.execute(
                "select source_path,status,datasette_expose,declared from database_inventory order by source_path"
            ).fetchall()
            self.assertEqual(
                [("/mnt/data/app.sqlite", "missing", 0, 1),
                 ("/srv/runtime/runtime.db", "remote_declared", 0, 1)],
                rows,
            )
            changes_after_first = conn.total_changes
            self.assertEqual(0, database_inventory.migrate_legacy_inventory(conn))
            self.assertEqual(changes_after_first, conn.total_changes)

    def test_reconcile_is_idempotent_and_maps_repo_project_host(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "repo"
            self.git("init", str(repo))
            database = repo / "state-without-extension"
            with sqlite3.connect(database) as database_conn:
                database_conn.execute("create table sample(id integer)")
            conn = self.make_schema(root / "inventory.sqlite")
            self.addCleanup(conn.close)
            conn.execute(
                """INSERT INTO repositories(
                       repository_id,project_id,host_id,location,kind,canonical,
                       worktree_path,remote_url
                   ) VALUES(?,?,?,?,?,?,?,?)""",
                ("R1", 1, "H0001", str(repo), "git", 1, str(repo), "https://example/repo.git"),
            )
            first = database_inventory.reconcile(conn, [root])
            changes_after_first = conn.total_changes
            second = database_inventory.reconcile(conn, [root])
            self.assertEqual(first, second)
            self.assertEqual(changes_after_first, conn.total_changes)
            self.assertEqual(1, conn.execute("select count(*) from database_inventory").fetchone()[0])
            row = conn.execute(
                """select project_id,project_slug,repository_id,host_id,db_name,status
                     from database_inventory"""
            ).fetchone()
            self.assertEqual((1, "example", "R1", "H0001", database.name, "present"), row)

    def test_reconcile_uses_requested_host_for_unregistered_repository(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "unregistered"
            self.git("init", str(repo))
            with sqlite3.connect(repo / "state.sqlite") as source:
                source.execute("create table sample(id integer)")
            conn = self.make_schema(root / "inventory.sqlite")
            self.addCleanup(conn.close)
            database_inventory.reconcile(conn, [repo], host_id="H0001")
            self.assertEqual((None, "H0001"), conn.execute(
                "select project_id,host_id from database_inventory"
            ).fetchone())

    def test_measurement_tracks_logical_disk_wal_and_verified_datasette_observation(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "repo"
            self.git("init", str(repo))
            database = repo / "state.sqlite"
            writer = sqlite3.connect(database)
            self.addCleanup(writer.close)
            writer.execute("PRAGMA journal_mode=WAL")
            writer.execute("create table sample(payload text)")
            writer.execute("insert into sample values(?)", ("x" * 8192,))
            writer.commit()
            self.assertTrue((repo / "state.sqlite-wal").is_file())
            conn = self.make_schema(root / "inventory.sqlite")
            self.addCleanup(conn.close)
            conn.execute(
                """INSERT INTO repositories(
                       repository_id,project_id,host_id,location,kind,canonical,
                       worktree_path,remote_url
                   ) VALUES(?,?,?,?,?,?,?,?)""",
                ("R1", 1, "H0001", str(repo), "git", 1, str(repo), "https://example/repo.git"),
            )
            source = str(database.resolve())
            database_inventory.reconcile(
                conn, [root], datasette_observations={source: (True, "test:datasette-unit")},
                check_integrity=True,
            )
            row = conn.execute(
                """select logical_size_bytes,disk_size_bytes,wal_size_bytes,shm_size_bytes,
                          measurement_source,datasette_observed,datasette_source,integrity_status
                     from database_inventory where source_path=?""", (source,)
            ).fetchone()
            self.assertGreater(row[0], 0)
            self.assertEqual(row[1], database.stat().st_size + row[2] + row[3])
            self.assertGreater(row[2], 0)
            self.assertEqual(("stat+sqlite_pragma", 1, "test:datasette-unit", "ok"), row[4:])
            database_inventory.reconcile(
                conn, [root], datasette_observations={source: (False, "test:explicit-disabled")},
            )
            self.assertEqual((0, "test:explicit-disabled"), conn.execute(
                "select datasette_observed,datasette_source from database_inventory where source_path=?", (source,)
            ).fetchone())

    def test_rename_and_deletion_mark_old_rows_missing_without_fabricated_sizes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "repo"
            self.git("init", str(repo))
            original = repo / "original.sqlite"
            with sqlite3.connect(original) as writer:
                writer.execute("create table sample(id integer)")
            conn = self.make_schema(root / "inventory.sqlite")
            self.addCleanup(conn.close)
            conn.execute(
                """INSERT INTO repositories(
                       repository_id,project_id,host_id,location,kind,canonical,
                       worktree_path,remote_url
                   ) VALUES(?,?,?,?,?,?,?,?)""",
                ("R1", 1, "H0001", str(repo), "git", 1, str(repo), "https://example/repo.git"),
            )
            database_inventory.reconcile(conn, [root])
            renamed = repo / "renamed.sqlite"
            original.rename(renamed)
            database_inventory.reconcile(conn, [root])
            old = conn.execute(
                "select status,logical_size_bytes,disk_size_bytes,measurement_source from database_inventory where source_path=?",
                (str(original.resolve()),),
            ).fetchone()
            self.assertEqual(("missing", None, None, "path_missing"), old)
            self.assertEqual("present", conn.execute(
                "select status from database_inventory where source_path=?", (str(renamed.resolve()),)
            ).fetchone()[0])
            renamed.unlink()
            database_inventory.reconcile(conn, [root])
            self.assertEqual(("missing", None), conn.execute(
                "select status,disk_size_bytes from database_inventory where source_path=?", (str(renamed.resolve()),)
            ).fetchone())

    def test_remote_declared_and_unobserved_datasette_remain_unknown(self):
        with tempfile.TemporaryDirectory() as tmp:
            conn = self.make_schema(Path(tmp) / "inventory.sqlite")
            self.addCleanup(conn.close)
            database_inventory.ensure_schema(conn)
            database_inventory._upsert_declared(
                conn, "/srv/remote/state.sqlite", 1, "H0002", "state.sqlite", "canonical runtime",
                legacy_source="test",
            )
            row = conn.execute(
                """select status,logical_size_bytes,disk_size_bytes,datasette_observed,
                          datasette_observed_at from database_inventory"""
            ).fetchone()
            self.assertEqual(("remote_declared", None, None, None, None), row)

    def test_declared_local_runtime_is_measured_without_discovery_scan(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            database = root / "runtime.sqlite"
            with sqlite3.connect(database) as writer:
                writer.execute("create table sample(id integer)")
            conn = self.make_schema(root / "inventory.sqlite")
            self.addCleanup(conn.close)
            database_inventory.ensure_schema(conn)
            database_inventory._upsert_declared(
                conn, str(database), 1, "H0001", database.name, "canonical runtime",
                legacy_source="test",
            )
            database_inventory.reconcile(conn, [])
            row = conn.execute(
                "select status,logical_size_bytes,disk_size_bytes,measurement_source from database_inventory"
            ).fetchone()
            self.assertEqual("present", row[0])
            self.assertGreater(row[1], 0)
            self.assertEqual(row[1], row[2])
            self.assertEqual("stat+sqlite_pragma", row[3])

    def test_declared_runtime_symlink_is_measured_but_discovery_does_not_follow_it(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "runtime.sqlite"
            with sqlite3.connect(target) as writer:
                writer.execute("create table sample(id integer)")
            link = root / "runtime-link.sqlite"
            link.symlink_to(target)
            self.assertFalse(database_inventory.is_sqlite_file(link))
            self.assertTrue(database_inventory.is_sqlite_file(link, follow_symlink=True))
            self.assertIsNotNone(database_inventory.measure_sqlite(link, check_integrity=True))

    def test_reconcile_lock_refuses_second_owner_without_writing(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            database_path = root / "inventory.sqlite"
            conn = self.make_schema(database_path)
            conn.close()
            lock_path = root / "database-inventory.lock"
            with lock_path.open("a+", encoding="utf-8") as lock, patch.object(
                database_inventory, "RECONCILE_LOCK", lock_path
            ):
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                self.assertEqual(75, database_inventory.reconcile_command(database_path, [], "H0001"))
            with sqlite3.connect(database_path) as readback:
                self.assertEqual(0, readback.execute(
                    "select count(*) from sqlite_master where type='table' and name='database_inventory'"
                ).fetchone()[0])

    def test_reconcile_discovery_does_not_hold_sqlite_write_lock(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            database_path = root / "inventory.sqlite"
            conn = self.make_schema(database_path)
            conn.close()
            lock_path = root / "database-inventory.lock"
            collect = database_inventory._collect_reconciliation_snapshot
            concurrent_write_succeeded = False

            def collect_while_another_writer_commits(*args, **kwargs):
                nonlocal concurrent_write_succeeded
                with sqlite3.connect(database_path, timeout=0) as writer:
                    writer.execute("BEGIN IMMEDIATE")
                    writer.execute("update projects set name=name where project_id=1")
                    writer.commit()
                concurrent_write_succeeded = True
                return collect(*args, **kwargs)

            with (
                patch.object(database_inventory, "RECONCILE_LOCK", lock_path),
                patch.object(
                    database_inventory, "_collect_reconciliation_snapshot",
                    side_effect=collect_while_another_writer_commits,
                ),
            ):
                self.assertEqual(
                    0, database_inventory.reconcile_command(database_path, [], "H0001")
                )
            self.assertTrue(concurrent_write_succeeded)

    def test_reconcile_recollects_when_measured_source_changes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "repo"
            self.git("init", str(repo))
            source = repo / "state.sqlite"
            with sqlite3.connect(source) as writer:
                writer.execute("create table sample(id integer)")
            database_path = root / "inventory.sqlite"
            conn = self.make_schema(database_path)
            conn.execute(
                """INSERT INTO repositories(
                       repository_id,project_id,host_id,location,kind,canonical,
                       worktree_path,remote_url
                   ) VALUES(?,?,?,?,?,?,?,?)""",
                ("R1", 1, "H0001", str(repo), "git", 1, str(repo), "https://example/repo.git"),
            )
            conn.commit()
            conn.close()
            lock_path = root / "database-inventory.lock"
            collect = database_inventory._collect_reconciliation_snapshot
            collections = 0

            def collect_then_change_source(*args, **kwargs):
                nonlocal collections
                snapshot = collect(*args, **kwargs)
                collections += 1
                if collections == 1:
                    source.unlink()
                    with sqlite3.connect(source) as writer:
                        writer.execute("create table replacement(id integer)")
                return snapshot

            with (
                patch.object(database_inventory, "RECONCILE_LOCK", lock_path),
                patch.object(
                    database_inventory, "_collect_reconciliation_snapshot",
                    side_effect=collect_then_change_source,
                ),
            ):
                self.assertEqual(
                    0, database_inventory.reconcile_command(database_path, [], "H0001")
                )
            self.assertEqual(2, collections)

    def test_additive_schema_exposes_measurement_fields_in_read_view(self):
        with tempfile.TemporaryDirectory() as tmp:
            conn = self.make_schema(Path(tmp) / "inventory.sqlite")
            self.addCleanup(conn.close)
            database_inventory.ensure_schema(conn)
            columns = {row[1] for row in conn.execute("pragma table_info(database_inventory)")}
            self.assertTrue({
                "logical_size_bytes", "disk_size_bytes", "wal_size_bytes", "shm_size_bytes",
                "measurement_at", "measurement_source", "datasette_observed",
                "datasette_observed_at", "datasette_source", "integrity_checked_at", "integrity_status",
            } <= columns)
            view_columns = {row[1] for row in conn.execute("pragma table_info(database_inventory_read)")}
            self.assertTrue({"logical_size_bytes", "disk_size_bytes", "datasette_observed", "integrity_status"} <= view_columns)

    def test_database_inventory_read_view_joins_fk_labels_and_is_idempotent(self):
        with tempfile.TemporaryDirectory() as tmp:
            conn = self.make_schema(Path(tmp) / "inventory.sqlite")
            self.addCleanup(conn.close)
            conn.execute(
                """INSERT INTO repositories(
                       repository_id,project_id,host_id,location,kind,branch,head,
                       status,canonical,worktree_path,remote_url,runtime_path
                   ) VALUES('R1',1,'H0001','/src/example','git','main','abc123',
                            'active',1,'/src/example','https://example/repo.git','/srv/example')"""
            )
            database_inventory.ensure_schema(conn)
            view_sql = conn.execute(
                "select sql from sqlite_master where type='view' and name='database_inventory_read'"
            ).fetchone()[0]
            database_inventory.ensure_schema(conn)
            self.assertEqual(
                view_sql,
                conn.execute(
                    "select sql from sqlite_master where type='view' and name='database_inventory_read'"
                ).fetchone()[0],
            )
            conn.execute(
                """INSERT INTO database_inventory(
                       inventory_id,project_id,project_slug,repository_id,repo_identity,
                       host_id,db_name,source_path,classification,status,last_seen,
                       datasette_expose,sync_to_oracle,declared,notes
                   ) VALUES('DBI-1',1,'example','R1','demo-org/example','H0001',
                            'state.sqlite','/src/example/state.sqlite','canonical','present',
                            '2026-09-27T12:30:00Z',1,0,1,'source inventory note')"""
            )
            row = conn.execute(
                """SELECT project_slug,project_name,repository_location,repository_remote_url,
                          host_name,host_kind,db_name,source_path,last_seen,notes
                     FROM database_inventory_read WHERE inventory_id='DBI-1'"""
            ).fetchone()
            self.assertEqual(
                (
                    "example", "Example Project", "/src/example", "https://example/repo.git",
                    "fedora", "workstation", "state.sqlite", "/src/example/state.sqlite",
                    "2026-09-27T12:30:00Z", "source inventory note",
                ),
                row,
            )
            self.assertEqual("ok", conn.execute("PRAGMA integrity_check").fetchone()[0])
            self.assertEqual([], conn.execute("PRAGMA foreign_key_check").fetchall())

    def test_private_clinical_sources_and_settings_are_local_even_after_reselection(self):
        with tempfile.TemporaryDirectory() as tmp:
            conn = self.make_schema(Path(tmp) / "inventory.sqlite")
            self.addCleanup(conn.close)
            database_inventory.ensure_schema(conn)
            paths = ["/example/projects/sample/restricted.db", "/example/data/RESTRICTED.db",
                     "/example/derived/sensitive.sqlite", "/example/private-settings.sqlite",
                     "/example/private-archive.sqlite"]
            self.consultation_paths(conn)
            conn.executemany("INSERT INTO private_reserved_file VALUES(?,?)",
                             [(name, "a"*40) for name in ("restricted.db", "sensitive.sqlite",
                                                          "private-settings.sqlite", "private-archive.sqlite")])
            conn.execute("INSERT INTO private_consultation_rule VALUES(?, 'exact','selected',NULL,'[]',NULL,NULL)",
                         (paths[0],))
            for n, path in enumerate(paths):
                conn.execute("""INSERT INTO database_inventory
                    (inventory_id,host_id,db_name,source_path,classification,status,datasette_expose,sync_to_oracle)
                    VALUES(?, 'H0001', ?, ?, 'canonical', 'present', 1, 1)""",
                    (f"DBI-{n}", Path(path).name, path))
            counts, _ = database_inventory.apply_phase_c_decisions(conn)
            self.assertEqual(counts["excluded"], len(paths))
            self.assertEqual(conn.execute(
                "SELECT SUM(datasette_expose),SUM(sync_to_oracle) FROM database_inventory"
            ).fetchone()[:], (0, 0))

    def test_known_paths_are_not_automatic_exposure_grants(self):
        with tempfile.TemporaryDirectory() as tmp:
            conn = self.make_schema(Path(tmp) / "inventory.sqlite")
            self.addCleanup(conn.close)
            database_inventory.ensure_schema(conn)
            paths = [*self.consultation_paths(conn), "/example/mounted/fixture/state/events.sqlite",
                     "/example/raw-sample.db"]
            for n, path in enumerate(paths):
                conn.execute("""INSERT INTO database_inventory
                    (inventory_id,host_id,db_name,source_path,classification,status,datasette_expose,sync_to_oracle)
                    VALUES(?, 'H0001', ?, ?, 'canonical', 'present', 0, 0)""",
                    (f"DBI-{n}", Path(path).name, path))
            counts, rows = database_inventory.apply_phase_c_decisions(conn)
            self.assertEqual(counts["excluded"], len(paths))
            self.assertFalse(any(row["datasette_expose"] or row["sync_to_oracle"] for row in rows))

    def _selection_registry(self, root):
        db = root / "inventory.sqlite"
        conn = self.make_schema(db)
        try:
            database_inventory.ensure_schema(conn)
            conn.execute("""INSERT INTO database_inventory
                (inventory_id,host_id,db_name,source_path,classification,status,datasette_expose,sync_to_oracle)
                VALUES('local', 'H0001', 'private-settings.sqlite', ?, 'canonical', 'present', 1, 1)""",
                         (str(root / "private-settings.sqlite"),))
            conn.commit()
        finally:
            conn.close()
        db.chmod(0o600)
        return db

    @staticmethod
    def _grants(db):
        from contextlib import closing
        with closing(sqlite3.connect(db.as_uri() + "?mode=ro", uri=True)) as conn:
            return conn.execute("SELECT datasette_expose,sync_to_oracle FROM database_inventory").fetchall()

    def test_private_plan_keeps_a_recoverable_before_image(self):
        import json
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            db = self._selection_registry(root)
            with patch("ai.runtime_db.RUNTIME_DIR", root), patch("builtins.print") as log:
                self.assertEqual(0, database_inventory.dispatch(["database-inventory-select"], db_path=db))
            self.assertNotIn(str(root), str(log.call_args))
            plan, = (root / "exports").glob("consultation-*.json")
            self.assertEqual(plan.parent.stat().st_mode & 0o777, 0o700)
            self.assertEqual(plan.stat().st_mode & 0o777, 0o600)
            self.assertEqual(json.loads(plan.read_text())["selected"], [])
            backup, = (root / "backups/before-selection").glob("*.sqlite")
            self.assertEqual(self._grants(backup), [(1, 1)])
            self.assertEqual(self._grants(db), [(0, 0)])

    def test_private_plan_rejects_checkout_symlink_existing_or_shared_output_before_writes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            db = self._selection_registry(root)
            (root / "code").mkdir(mode=0o700)
            (root / "code/.git").touch()
            (root / "link.json").symlink_to(root / "secret")
            (root / "used.json").write_text("unchanged")
            (root / "shared").mkdir()
            (root / "shared").chmod(0o755)
            for name in ("code/x.json", "link.json", "used.json", "shared/x.json", "other.txt"):
                with self.subTest(case=name), patch("builtins.print") as log:
                    self.assertEqual(1, database_inventory.dispatch(
                        ["database-inventory-select", "--output", str(root / name)], db_path=db))
                    self.assertNotIn(str(root), str(log.call_args))
            self.assertEqual((root / "used.json").read_text(), "unchanged")
            self.assertFalse((root / "backups").exists())
            self.assertFalse((root / "secret").exists())
            self.assertEqual(self._grants(db), [(1, 1)])

    def test_private_plan_respects_registered_writers_and_compatibility_link(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            db = self._selection_registry(root)
            alias = root / "code" / "registry.sqlite"
            alias.parent.mkdir()
            (alias.parent / ".git").touch()
            alias.symlink_to(db)
            target = root / "plan.json"
            with patch("ai.runtime_db.RUNTIME_DB", db), patch("ai.runtime_db.COMPATIBILITY_DB", alias), \
                 patch("ai.runtime_db.CANONICAL_LOCK", root / "canonical.lock"), \
                 patch.object(database_inventory, "RECONCILE_LOCK", root / "scan.lock"), patch("builtins.print"):
                for name in ("canonical.lock", "scan.lock"):
                    with (root / name).open("a+") as busy:
                        fcntl.flock(busy, fcntl.LOCK_EX | fcntl.LOCK_NB)
                        with self.assertRaises(BlockingIOError):
                            database_inventory.selection_command(alias, target)
                        self.assertFalse(target.exists())
                        self.assertEqual(self._grants(db), [(1, 1)])
                self.assertEqual(database_inventory.selection_command(alias, target), 0)
                self.assertTrue(target.is_file())

    def test_private_plan_rolls_back_on_invalid_selection(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            db = self._selection_registry(root)
            target = root / "plan.json"
            with patch.object(database_inventory, "build_phase_c_plan", side_effect=ValueError), \
                    self.assertRaises(ValueError):
                database_inventory.selection_command(db, target)
            self.assertFalse(target.exists())
            self.assertEqual(self._grants(db), [(1, 1)])

    def test_phase_c_decisions_cover_every_row_without_schema_changes(self):
        with tempfile.TemporaryDirectory() as tmp:
            conn = self.make_schema(Path(tmp) / "inventory.sqlite")
            self.addCleanup(conn.close)
            database_inventory.ensure_schema(conn)
            self.consultation_paths(conn)
            columns_before = [row[1] for row in conn.execute("pragma table_info(database_inventory)")]
            rows = [
                ("DBI-selected", 1, "example", "H0001", "roadmap.sqlite",
                 "/fixture/projects/example/roadmap.sqlite", "derived"),
                ("DBI-excluded", 1, "example", "H0001", "History",
                 "/repo/browser-profile/Default/History", "browser"),
                ("DBI-blocked", None, None, "H0001", "peewee-sqlite.v2.db",
                 "/fixture/cache/unknown.db", "canonical"),
            ]
            conn.executemany(
                """insert into database_inventory(
                       inventory_id,project_id,project_slug,host_id,db_name,source_path,
                       classification,status,canonical,datasette_expose,sync_to_oracle,declared
                     ) values(?,?,?,?,?,?,?,'present',0,0,0,0)""",
                rows,
            )
            conn.execute("UPDATE database_inventory SET datasette_expose=1 WHERE inventory_id='DBI-selected'")
            counts, decisions = database_inventory.apply_phase_c_decisions(conn)
            self.assertEqual(conn.execute(
                "SELECT sync_to_oracle FROM database_inventory WHERE inventory_id='DBI-selected'"
            ).fetchone()[0], 0)
            self.assertEqual({"selected": 1, "excluded": 1, "blocked": 1}, counts)
            changes = conn.total_changes
            repeat_counts, repeat_decisions = database_inventory.apply_phase_c_decisions(conn)
            self.assertEqual(counts, repeat_counts)
            self.assertEqual(decisions, repeat_decisions)
            self.assertEqual(changes, conn.total_changes)
            self.assertEqual(columns_before, [row[1] for row in conn.execute("pragma table_info(database_inventory)")])
            plan = database_inventory.build_phase_c_plan(conn, decisions)
            self.assertEqual(["DBI-selected"], [row["inventory_id"] for row in plan["selected"]])
            self.assertEqual(["DBI-blocked"], [row["inventory_id"] for row in plan["unowned_or_blocked"]])
            self.assertEqual(3, len(plan["decisions"]))
            self.assertEqual([], plan["repo_tasks"])


if __name__ == "__main__":
    unittest.main()
