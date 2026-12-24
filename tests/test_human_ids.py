import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT))
from ai import human_ids  # noqa: E402


class HumanIdTests(unittest.TestCase):
    def make_database(self, root: Path) -> sqlite3.Connection:
        archive = root / "example-archive/index/archive.sqlite"
        archive.parent.mkdir(parents=True)
        with sqlite3.connect(archive) as external:
            external.execute("create table sessions(archive_id text primary key)")
            external.execute("insert into sessions values('uuid-execution')")
        conn = sqlite3.connect(root / "megavault.sqlite")
        conn.execute("pragma foreign_keys=on")
        conn.executescript(
            """
            create table projects(project_id integer primary key,slug text,name text,status text,archived integer);
            create table prompt_codex(id integer primary key,project_id integer,title text,status text);
            create table project_operations(operation_id integer primary key,project_id integer,operation text,command text,scope text,risk_level text);
            create table services(service_id text primary key);
            create table database_inventory(inventory_id text primary key,source_path text,status text,canonical integer);
            insert into projects values(23,'megavault','MegaVault','active',0);
            insert into prompt_codex values(42,23,'Registry','launched');
            insert into project_operations values(7,23,'validate','python3 megavault.py validate','local','low');
            insert into services values('text-service-key');
            """
        )
        conn.execute("insert into database_inventory values('archive-db',?,'present',1)", (str(archive),))
        from ai import installation
        installation.create_tables(conn)
        conn.execute("insert into private_input_path values('codex',?,'timeline',?)", (str(archive),"a"*40))
        conn.execute("insert into database_inventory values('text-db-key','/runtime/data.sqlite','present',1)")
        return conn

    def test_archive_resolution_needs_one_exact_configured_source(self):
        with tempfile.TemporaryDirectory() as tmp:
            conn = self.make_database(Path(tmp))
            self.addCleanup(conn.close)
            self.assertEqual("archive-db", human_ids._archive_source(conn)[0])
            conn.execute("INSERT INTO database_inventory SELECT 'copy',source_path,status,canonical "
                         "FROM database_inventory WHERE inventory_id='archive-db'")
            self.assertIsNone(human_ids._archive_source(conn))
            conn.execute("DELETE FROM database_inventory WHERE inventory_id='copy'")
            conn.execute("DELETE FROM private_input_path")
            self.assertIsNone(human_ids._archive_source(conn))

    def test_direct_and_mapped_types_are_stable_and_resolvable(self):
        with tempfile.TemporaryDirectory() as tmp:
            conn = self.make_database(Path(tmp))
            self.addCleanup(conn.close)
            human_ids.ensure_schema(conn)
            first = human_ids.sync_mappings(conn, "2026-10-12T00:00:00+00:00")
            count = conn.execute("select count(*) from human_id_mappings").fetchone()[0]
            second = human_ids.sync_mappings(conn, "2026-10-12T01:00:00+00:00")
            self.assertEqual({"CR": 1, "SD": 1, "DB": 2}, first)
            self.assertEqual({"CR": 0, "SD": 0, "DB": 0}, second)
            self.assertEqual(count, conn.execute("select count(*) from human_id_mappings").fetchone()[0])
            for reference in ("P42", "PRJ23", "CMD7", "CR1", "SD1", "DB1"):
                self.assertEqual(reference, human_ids.resolve(conn, reference)["sigla"])

    def test_collision_delete_and_tombstone_revival_fail_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            conn = self.make_database(Path(tmp))
            self.addCleanup(conn.close)
            human_ids.ensure_schema(conn)
            human_ids.sync_mappings(conn, "2026-10-12T00:00:00+00:00")
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute("delete from human_id_mappings where sigla='SD1'")
            conn.execute("update human_id_mappings set status='tombstone',tombstoned_at='2026-10-12T01:00:00Z' where sigla='SD1'")
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute("update human_id_mappings set status='active',tombstoned_at=null where sigla='SD1'")


if __name__ == "__main__":
    unittest.main()
