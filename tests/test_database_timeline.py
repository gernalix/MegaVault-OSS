"""Private source policy, time, overlap, provenance and retry behavior."""

import contextlib
import fcntl
import io
import json
import os
import sqlite3
import tempfile
import unittest
from datetime import date, datetime
from pathlib import Path
from unittest.mock import patch

from ai import database_inventory as inv, database_catalog as catalog, database_time as clock
from ai import database_sources as sources, database_timeline as timeline, database_volumes as volumes


class TimeTests(unittest.TestCase):
    def test_civil_day_and_fold(self):
        for date, hours in (("2026-03-29", 23), ("2026-10-25", 25), ("2026-10-26", 24)):
            start, end = clock.window(date)
            self.assertEqual(hours * 3600 * 1000000, end - start)
        self.assertRaisesRegex(ValueError, "ambiguous", clock.window, "2026-10-25T02:25")
        self.assertRaisesRegex(ValueError, "nonexistent", clock.window, "2026-03-29T02:20:00")
        a, b = clock.window("2026-10-25T02:25+02:00/2026-10-25T02:25+01:00")
        self.assertEqual(3600000000, b - a)
        self.assertEqual((a, a + 1), clock.window(str(a)))
        self.assertRaises(ValueError, clock.window, "2026-01-03/2026-01-01")

    def test_precision_and_detection(self):
        t = 1767225600123456
        for raw, fmt in ((t, "unix_us"), (t * 1000, "unix_ns"),
                         ("1767225600.123456", "unix_s"), (t + clock.CHROME_OFFSET, "chrome_us"),
                         ("2026-01-01T01:00:00.123456+01:00", "iso")):
            self.assertEqual(t, clock.decode(raw, fmt))
            self.assertEqual(fmt, clock.detect(raw)[0])
        self.assertEqual("2026-01-01T00:00:00.123456Z", clock.render(t))
        self.assertEqual(0, clock.decode(2440587.5, "julian"))
        self.assertIsNone(clock.detect(12345))
        self.assertIsNone(clock.detect("not a timestamp"))
        self.assertEqual("modified", clock.role("updatedAt"))
        self.assertEqual("planned", clock.role("expected_end_ms"))
        self.assertEqual("created", clock.role("created_at_ms"))
        self.assertRaises(ValueError, clock.decode, "2026-01-01", "date")

    def test_real_seconds_round_the_stored_binary_value_once(self):
        for value in (1700000000.0000055, -1700000000.0000055, 0.000001, -0.000001, 0.0078125):
            dt = datetime.fromtimestamp(value, tz=clock.UTC)
            self.assertEqual(clock.micros(dt), clock.decode(value, "unix_s"))
        self.assertEqual(1700000000000005, clock.decode(1700000000.0000055, "unix_s"))
        self.assertEqual(1700000000000006, clock.decode("1700000000.0000055", "unix_s"))
        for invalid in (float("inf"), float("nan")):
            self.assertRaises(ValueError, clock.decode, invalid, "unix_s")


class TimelineTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.home = Path(temp.name)
        self.enterContext(patch.object(Path, "home", return_value=self.home))
        self.enterContext(patch.object(volumes, "mounted", return_value=[volumes.Volume("v", str(self.home))]))
        self.enterContext(patch.object(inv, "RECONCILE_LOCK", self.home / "lock"))
        from ai import installation
        self.enterContext(patch.object(installation, "snapshot_pattern", return_value={
            "profile": "application", "file_prefix": "application", "directory": str(self.home / "Downloads")}))
        self.enterContext(patch.object(installation, "local_rows", return_value=[
            dict(purpose="timeline", source="activitywatch", location=str(self.home / "demo-activity/history.db")),
            dict(purpose="timeline", source="codex", location=str(self.home / ".local/share/example-archive/index/archive.sqlite")),
        ]))
        self.registry = self.home / "registry"
        self.conn = sqlite3.connect(self.registry)
        self.addCleanup(self.conn.close)
        self.conn.executescript("""
            PRAGMA foreign_keys=ON;
            CREATE TABLE database_inventory(
               inventory_id TEXT PRIMARY KEY, source_path TEXT, host_id TEXT,
               status TEXT, classification TEXT, declared INTEGER, file_identity TEXT,
               file_version TEXT, content_sha256 TEXT);
        """)
        self.start, self.end = clock.window("2026-01-01", zone=clock.UTC)

    def put(self, rel, schema="", rows=(), status="present"):
        path = self.home / rel
        path.parent.mkdir(exist_ok=True, parents=True)
        if schema:
            with contextlib.closing(sqlite3.connect(path)) as db:
                db.executescript(schema)
                if rows:
                    db.executemany("INSERT INTO eventmodel VALUES(?,?,?,?)", rows)
                    db.commit()
        key = inv._inventory_id("H0001", str(path))
        self.conn.execute("INSERT INTO database_inventory VALUES(?,?,'H0001',?,'derived',0,NULL,NULL,NULL)",
                          (key, str(path), status))
        self.conn.commit()
        return key, path

    def aw(self):
        return self.put("demo-activity/history.db",
                        "CREATE TABLE eventmodel(id INTEGER PRIMARY KEY,timestamp TEXT,duration REAL,datastr TEXT);",
                        [(1, "2025-12-29 00:00:00+00:00", 259200, "outside"),
                         (2, "2025-12-29 00:00:00+00:00", 259201, "private"),
                         (3, "2026-01-01 01:00:00.123456+00:00", 3.502, "private"),
                         (4, "2026-01-01 01:00:00+00:00", 0, "private"),
                         (5, "2026-01-02 00:00:00+00:00", 1, "outside")])

    def search(self, **kw):
        return timeline.query(self.conn, self.registry, begin=self.start, end=self.end, **kw)

    def test_consent_before_open_projection_overlap_sort_and_counts(self):
        self.aw()
        with patch.object(sources, "reader", side_effect=AssertionError):
            denied = self.search(wanted=["activitywatch"])
        self.assertEqual("consent_required", denied["excluded"][0]["reason"])
        opts = dict(allow=["activitywatch"], wanted=["activitywatch"])
        result = self.search(**opts)
        self.assertEqual("OK", result["status"])
        self.assertEqual([2, 4, 3], [r["record"]["value"] for r in result["events"]])
        self.assertEqual(3502000, result["events"][-1]["duration_us"])
        self.assertTrue(result["events"][0]["carry_in"])
        self.assertNotIn("private", json.dumps(result))
        self.assertNotIn(str(self.home), json.dumps(result))
        self.assertEqual(3, self.search(limit=0, **opts)["total"])
        self.assertTrue(self.search(limit=1, **opts)["truncated"])
        point = timeline.query(self.conn, self.registry, begin=self.start, end=self.start + 1, **opts)
        self.assertEqual([2], [r["record"]["value"] for r in point["events"]])

    def test_profile_mix_and_deleted_snapshot_rows(self):
        self.aw()
        self.put(".config/google-chrome/Default/History", f"""
          CREATE TABLE visits(id INTEGER PRIMARY KEY,visit_time INTEGER,visit_duration INTEGER,url TEXT);
          INSERT INTO visits VALUES(42,{clock.CHROME_OFFSET+self.start+2},17,'secret');
        """)
        self.put("Downloads/application-2025-12-31-1000.db", "CREATE TABLE sessions(id);")
        key, _ = self.put("Downloads/application-2026-01-02-1000.db", f"""
          CREATE TABLE sessions(id INTEGER PRIMARY KEY,start_ms INTEGER,end_ms INTEGER,deleted_at_ms INTEGER);
          INSERT INTO sessions VALUES (1,{self.start//1000},NULL,NULL),(2,{self.start//1000},NULL,1);
          CREATE TABLE quick_event_entries(id INTEGER,timestamp_ms INTEGER,deleted_at_ms INTEGER);
          CREATE TABLE activity_sessions(id TEXT,started_at_utc_ms INTEGER,ended_at_utc_ms INTEGER);
        """)
        wanted = ["activitywatch", "chrome", "application"]
        result = self.search(wanted=wanted, allow=wanted)
        self.assertEqual("OK", result["status"])
        self.assertEqual(5, result["total"])
        ph, chrome = result["events"][1:3]
        self.assertTrue(ph["snapshot"])
        self.assertIsNone(ph["duration_us"])
        self.assertEqual(key, ph["inventory_id"])
        self.assertEqual(17, chrome["duration_us"])
        self.assertEqual("2026-01-01T00:00:00.000002Z", chrome["start_utc"])
        self.assertNotIn("secret", json.dumps(result))

    def test_mixed_availability_and_errors_are_scoped(self):
        self.aw()
        self.put(".local/share/example-archive/index/archive.sqlite", status="offline")
        self.put(".config/google-chrome/Default/History")
        wanted = ["activitywatch", "chrome", "codex"]
        data = self.search(allow=wanted, wanted=wanted)
        self.assertEqual("PARTIAL", data["status"])
        self.assertEqual({"missing", "offline"}, {r["reason"] for r in data["excluded"]})
        self.assertEqual(3, data["total"])

    def test_download_zero_sentinel_and_catalog_only_unqualified_timestamp(self):
        key, _ = self.put(".config/google-chrome/Default/History", f"""
            CREATE TABLE visits(id INTEGER PRIMARY KEY,visit_time INTEGER,visit_duration INTEGER);
            CREATE TABLE downloads(id INTEGER PRIMARY KEY,start_time INTEGER,end_time INTEGER,
                last_access_time INTEGER, target_path TEXT);
            INSERT INTO downloads VALUES(1,{self.start+clock.CHROME_OFFSET},0,0,'hidden');
            INSERT INTO downloads VALUES(2,{self.start+clock.CHROME_OFFSET+60},
              {self.start+clock.CHROME_OFFSET+80},{self.start+clock.CHROME_OFFSET+100},'hidden');
        """)
        aw, path = self.aw()
        with contextlib.closing(sqlite3.connect(path)) as writer:
            writer.executescript("""CREATE TABLE bucketmodel(key INTEGER PRIMARY KEY,created DATETIME);
                                    INSERT INTO bucketmodel VALUES(1,'2026-01-01 03:00:00');""")
        result = timeline.build_catalog(self.conn, self.registry, allow=[key,aw], wanted=[key,aw])
        self.assertEqual("OK", result["status"])
        fields = dict(self.conn.execute("""SELECT column_name,min_utc FROM database_time_columns
                                           WHERE table_name='downloads'"""))
        self.assertEqual(clock.render(self.start+80), fields["end_time"])
        self.assertEqual(clock.render(self.start+100), fields["last_access_time"])
        self.assertEqual(("timezone_required",), self.conn.execute(
            "SELECT ambiguity FROM database_time_columns WHERE table_name='bucketmodel'").fetchone())
        data = self.search(allow=[key], wanted=[key])
        self.assertEqual("OK",data["status"])
        self.assertEqual([None, 20], [e["duration_us"] for e in data["events"]])
        self.assertNotIn("hidden", json.dumps(data))
        self.assertEqual(3, self.search(allow=[aw], wanted=[aw])["total"])

    def test_generic_catalog_unusual_names_fks_indexes_and_timezone(self):
        key, path = self.put("state?#", """
          CREATE TABLE parent(id INTEGER PRIMARY KEY);
          CREATE TABLE slots(id INTEGER PRIMARY KEY,parent_id INTEGER REFERENCES parent(id),
              "odd""field" INTEGER, created_at TEXT, editedAt TEXT, started_ms INTEGER, ended_ms INTEGER,
              title TEXT, token TEXT, payload BLOB);
          CREATE INDEX idx_strange ON slots("odd""field");
          CREATE INDEX idx_secondary ON slots(parent_id,created_at);
          CREATE INDEX idx_partial ON slots(editedAt) WHERE parent_id IS NOT NULL;
          INSERT INTO slots VALUES (1,NULL,1767225601,'2026-01-01T01:00:00Z','2026-01-01T11:00:00',
          1767225600000,1767225605000,'do not return','2026-01-01',X'00');
          CREATE VIEW unsafe AS SELECT * FROM absent;
        """)
        opts = dict(wanted=[key], allow=[key])
        before = path.stat()
        for _ in range(2):
            result = timeline.build_catalog(self.conn, self.registry, **opts)
            self.assertEqual("OK", result["status"])
            self.assertEqual(1, result["sources"][0]["foreign_keys"])
        self.assertEqual([], self.conn.execute("PRAGMA foreign_key_check").fetchall())
        cols = {r[0]:r[1:] for r in self.conn.execute(
            "SELECT column_name,role,ambiguity,indexes_json FROM database_time_catalog_read")}
        self.assertEqual(("ambiguous", "value_shape_only", '["idx_strange"]'), cols['odd"field'])
        self.assertEqual("timezone_required", cols["editedAt"][1])
        self.assertEqual("[]", cols["created_at"][2])
        self.assertNotIn("token", cols)
        self.assertEqual("BLOCKED", self.search(**opts)["status"])
        result = self.search(include_inferred=True, assume=clock.COPENHAGEN, **opts)
        self.assertEqual(4, result["total"])
        self.assertTrue(all(r["evidence"] == "inferred" for r in result["events"]))
        self.assertEqual(5000000, result["events"][0]["duration_us"])
        self.assertTrue(all("do not return" not in str(r) for r in result["events"]))
        self.assertEqual(before.st_mtime_ns, path.stat().st_mtime_ns)
        with contextlib.closing(sqlite3.connect(path)) as writer:
            writer.execute("ALTER TABLE slots ADD COLUMN changed INTEGER")
        self.assertEqual("catalog_stale", self.search(include_inferred=True, **opts)["excluded"][0]["reason"])

    def test_wal_visibility_readonly_and_stale_identity(self):
        key, path = self.aw()
        with contextlib.closing(sqlite3.connect(path)) as writer:
            writer.execute("PRAGMA journal_mode=WAL")
            writer.execute("INSERT INTO eventmodel VALUES(12,'2026-01-01T02:00:00Z',1,NULL)")
            writer.commit()
            source = sources.Source(key, "activitywatch", path, "present", "derived")
            with sources.reader(source) as db:
                self.assertEqual(6, db.execute("SELECT count(*) FROM eventmodel").fetchone()[0])
                with self.assertRaises(sqlite3.OperationalError):
                    db.execute("DELETE FROM eventmodel")
            self.assertEqual(4, self.search(allow=[key], wanted=[key])["total"])
        self.conn.execute("UPDATE database_inventory SET file_identity='0:0'")
        self.assertEqual("identity_changed", self.search(allow=[key], wanted=[key])["excluded"][0]["reason"])

    def test_hot_journal_and_stale_results_are_never_returned(self):
        key, path = self.aw()
        Path(str(path)+"-journal").write_bytes(b"X"*1024)
        self.assertEqual("journal_busy", self.search(allow=[key], wanted=[key])["excluded"][0]["reason"])
        Path(str(path)+"-journal").unlink()
        normal = sources.reader
        @contextlib.contextmanager
        def unstable(*args, **kwargs):
            with normal(*args, **kwargs) as conn:
                yield conn
            raise sources.Unavailable("changed_during_read")
        with patch.object(sources, "reader", unstable):
            result = self.search(allow=[key], wanted=[key])
        self.assertEqual(0, result["total"])
        self.assertEqual([], result["events"])

    def test_idle_wal_does_not_touch_shm_and_concurrent_commit_rejects_snapshot(self):
        key, path = self.aw()
        source = sources.Source(key, "activitywatch", path, "present", "derived")
        with contextlib.closing(sqlite3.connect(path)) as writer:
            writer.execute("PRAGMA journal_mode=WAL")
            writer.execute("INSERT INTO eventmodel VALUES(11,'2026-01-01T00:00:00Z',1,NULL)")
            writer.commit()
            writer.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchall()
            before, (_, wal, shm, _) = volumes.version(str(path))
            self.assertEqual(0, wal.st_size)
            self.assertGreater(shm.st_size, 0)
            with sources.reader(source) as db:
                self.assertEqual(6, db.execute("SELECT COUNT(*) FROM eventmodel").fetchone()[0])
            self.assertEqual(before, volumes.version(str(path))[0])
            with self.assertRaisesRegex(sources.Unavailable, "changed_during_read"):
                with sources.reader(source) as db:
                    self.assertEqual(6, db.execute("SELECT COUNT(*) FROM eventmodel").fetchone()[0])
                    writer.execute("INSERT INTO eventmodel VALUES(12,'2026-01-01T00:01:00Z',1,NULL)")
                    writer.commit()
            with sources.reader(source) as db:
                self.assertEqual(7, db.execute("SELECT COUNT(*) FROM eventmodel").fetchone()[0])

    def test_idle_auxiliary_files_survive_first_reader_unchanged(self):
        key, path = self.aw()
        with contextlib.closing(sqlite3.connect(path)) as writer:
            writer.execute("PRAGMA journal_mode=WAL")
        Path(str(path)+"-wal").touch()
        shm = Path(str(path)+"-shm")
        shm.write_bytes(bytes(32768))
        os.utime(shm, (100, 100))
        before = volumes.version(str(path))[0]
        source = sources.Source(key, "activitywatch", path, "present", "derived")
        with sources.reader(source) as db:
            self.assertEqual(5, db.execute("SELECT COUNT(*) FROM eventmodel").fetchone()[0])
        self.assertEqual(before, volumes.version(str(path))[0])
        self.assertEqual(bytes(32768), shm.read_bytes())

    def test_cli_json_only(self):
        self.aw()
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = inv.dispatch(["database-timeline","query","2026-01-01","--zone","UTC","--allow",
                                 "activitywatch","--source","activitywatch","--limit","1"],db_path=self.registry)
        self.assertEqual(0, code)
        result = json.loads(out.getvalue())
        self.assertEqual((1,3), (result["returned"],result["total"]))
        self.assertIn("peak_rss_kib",result["metrics"])

    def test_grant_cannot_override_fedora_boundary(self):
        key, path = self.aw()
        volume = volumes.Volume("v", str(self.home), frozenset({str(path.parent)}))
        with (patch.object(volumes, "mounted", return_value=[volume]),
              patch.object(sources, "reader", side_effect=AssertionError)):
            denied = self.search(wanted=[key], allow=[key])
        self.assertEqual("outside_fedora", denied["excluded"][0]["reason"])

    def test_alias_dedup_does_not_merge_simultaneous_distinct_records(self):
        key, path = self.aw()
        duplicate, alias = self.put("also.sqlite")
        os.link(path, alias)
        with patch.object(sources, "identify", return_value="activitywatch"):
            result = self.search(allow=[key,duplicate], wanted=[key,duplicate])
        self.assertEqual(3, result["total"])
        self.assertEqual("duplicate",result["excluded"][0]["reason"])

    def test_catalog_does_not_leak_payload_or_expand_untrusted_schema(self):
        key, _ = self.aw()
        self.assertEqual("OK", timeline.build_catalog(self.conn, self.registry, allow=[key], wanted=[key])["status"])
        fields = self.conn.execute("SELECT column_name FROM database_time_columns ORDER BY column_name").fetchall()
        self.assertEqual([("duration",),("timestamp",)],fields)
        self.assertFalse(any("private" in line for line in self.conn.iterdump()))

    def test_incomplete_reviewed_schema_is_not_reported_as_complete(self):
        key, _ = self.put("Downloads/application-2025-01-02-1000.db",
                          "CREATE TABLE sessions(id INTEGER, start_ms INTEGER);")
        result = timeline.build_catalog(self.conn, self.registry, allow=[key], wanted=[key])
        self.assertEqual("PARTIAL", result["status"])
        self.assertEqual(3, len(result["sources"][0]["unavailable_tables"]))

    def test_independent_comparison_finds_missing_and_miscalculated_events(self):
        from tools import verify_database_timeline as verify
        key, path = self.aw()
        source = sources.Source(key,"activitywatch",path,"present","canonical")
        day = date(2026,1,1)
        periods = {day:verify.bounds(day)}
        expected, report = verify.direct(source, periods)
        a,b = clock.window(day.isoformat())
        result = timeline.query(self.conn, self.registry, allow=[key], wanted=[key], begin=a, end=b)
        comparison = verify.compare(result, expected[day])
        self.assertEqual(0,comparison["duration_errors"])
        self.assertEqual(1,comparison["recall"])
        self.assertEqual(1,comparison["precision"])
        result["events"].pop()
        result["events"][0]["duration_us"] = 33
        comparison = verify.compare(result,expected[day])
        self.assertEqual(1,comparison["missing"])
        self.assertEqual(1,comparison["duration_errors"])
        self.assertEqual(3,report[0]["active_days"])
        self.assertEqual(2,report[0]["days_without_starts"])

    def test_invalid_reference_run_suppresses_precision_metrics(self):
        from tools import verify_database_timeline as verify
        self.aw()
        with (patch.object(verify, "direct", side_effect=sources.Unavailable("changed_during_read")),
              patch.object(verify, "measure", side_effect=AssertionError)):
            report = verify.benchmark(self.registry, [date(2026, 1, 1)], ["activitywatch"], 1)
        self.assertEqual("PARTIAL", report["status"])
        self.assertEqual("changed_during_read", report["failures"][0]["reason"])
        self.assertEqual([], report["trials"])

    def test_stable_long_read_never_copies_on_unsupported_filesystem(self):
        key, path = self.aw()
        with contextlib.closing(sqlite3.connect(path)) as writer:
            self.assertEqual("wal", writer.execute("PRAGMA journal_mode=WAL").fetchone()[0])
        source = sources.Source(key, "activitywatch", path, "present", "derived")
        before = path.stat()
        with (patch.object(fcntl, "FICLONE", 123, create=True),
              patch.object(fcntl, "ioctl", side_effect=OSError) as clone,
              sources.reader(source, long_read=True) as db):
            self.assertEqual(1, clone.call_count)
            self.assertEqual(5, db.execute("SELECT COUNT(*) FROM eventmodel").fetchone()[0])
        self.assertEqual(before.st_mtime_ns, path.stat().st_mtime_ns)
        self.assertFalse(Path(str(path)+"-wal").exists())
        self.assertFalse(Path(str(path)+"-shm").exists())
        self.assertFalse(any(self.home.rglob(".timeline-*")))

    def test_codex_state_is_a_creation_fact_not_a_continuous_session(self):
        self.put(".codex/state_5.sqlite", """
          CREATE TABLE threads(id TEXT PRIMARY KEY, created_at_ms INTEGER, updated_at_ms INTEGER, title TEXT);
          INSERT INTO threads VALUES('technical-id',1767225600000,1767255600000,'not public');
        """)
        self.put(".codex/state_10.sqlite", """
          CREATE TABLE threads(id TEXT PRIMARY KEY, created_at_ms INTEGER, updated_at_ms INTEGER, title TEXT);
          INSERT INTO threads VALUES('new-id',1767225600000,1767255600000,'not public');
        """)
        result = self.search(allow=["codex"],wanted=["codex-state"])
        self.assertEqual(1,result["total"])
        event = result["events"][0]
        self.assertEqual("new-id",event["record"]["value"])
        self.assertEqual("created",event["role"])
        self.assertIsNone(event["duration_us"])
