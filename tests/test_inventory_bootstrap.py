import os
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT))
from ai import inventory_bootstrap  # noqa: E402


class InventoryBootstrapTests(unittest.TestCase):
    def git(self, *args: str, cwd: Path | None = None) -> None:
        subprocess.run(["git", *args], cwd=cwd, check=True, stdout=subprocess.DEVNULL)

    def fixture(self, root: Path) -> tuple[sqlite3.Connection, Path]:
        repo = root / "repo"
        repo.mkdir()
        self.git("init", cwd=repo)
        (repo / "tools").mkdir()
        script = repo / "tools/run.py"
        script.write_text("#!/usr/bin/env python3\n", encoding="utf-8")
        os.chmod(script, 0o755)
        with sqlite3.connect(repo / "state.bin") as data:
            data.execute("create table sample(id integer)")
        conn = sqlite3.connect(root / "registry.sqlite")
        conn.execute("pragma foreign_keys=on")
        conn.executescript(
            """
            create table projects(project_id integer primary key,slug text,name text,status text,archived integer);
            create table hosts(host_id text primary key,name text);
            create table repositories(repository_id text primary key,project_id integer references projects,location text,kind text,branch text,head text,status text,canonical integer,repository_kind text,host_id text references hosts,worktree_path text,remote_url text,runtime_path text);
            create table services(service_id text primary key,project_id integer references projects,host_id text references hosts,name text not null,scope text,unit text,runtime_path text,state text,purpose text,source_ref text);
            create table project_operations(operation_id integer primary key autoincrement,project_id integer references projects,operation text,command text,scope text,host text,workdir text,risk_level text,notes text,unique(project_id,operation));
            create table database_inventory(inventory_id text primary key,project_id integer,project_slug text,repository_id text,re repo_identity text);
            """.replace("re repo_identity text", "repo_identity text,repo_path text,repo_origin text,git_common_dir text,host_id text references hosts,db_name text not null,source_path text not null,classification text not null,status text not null,last_seen text,canonical integer not null default 0,datasette_expose integer not null default 0,sync_to_oracle integer not null default 0,declared integer not null default 0,legacy_source text,notes text,unique(host_id,source_path)")
        )
        conn.execute("insert into projects values(1,'sample','Sample','active',0)")
        conn.execute("insert into hosts values('H0001','fedora')")
        conn.execute("insert into repositories values('R1',1,?,'local',null,null,'active',1,'local_worktree','H0001',?,null,null)", (str(repo), str(repo)))
        return conn, repo

    def test_report_is_read_only_and_covers_registered_repository(self):
        with tempfile.TemporaryDirectory() as tmp:
            conn, _repo = self.fixture(Path(tmp))
            self.addCleanup(conn.close)
            before = conn.total_changes
            with mock.patch.object(inventory_bootstrap, "_unit_paths", return_value=[]):
                report = inventory_bootstrap.build_report(conn)
            self.assertEqual(before, conn.total_changes)
            self.assertEqual(1, report["coverage"]["observable"])
            self.assertEqual(1, report["commands"]["new"])
            self.assertEqual(1, report["databases"]["new"])

    def test_schema_and_reconciliation_are_idempotent(self):
        with tempfile.TemporaryDirectory() as tmp:
            conn, repo = self.fixture(Path(tmp))
            self.addCleanup(conn.close)
            inventory_bootstrap.ensure_schema(conn)
            report = inventory_bootstrap.build_report(conn)
            stamp = "2026-10-12T00:00:00+00:00"
            first = inventory_bootstrap._apply_commands(conn, report["proposed"]["commands"], stamp)
            second = inventory_bootstrap._apply_commands(conn, report["proposed"]["commands"], stamp)
            from ai import database_inventory
            database_inventory.reconcile(conn, [repo], mark_missing=False)
            database_inventory.reconcile(conn, [repo], mark_missing=False)
            self.assertEqual((1, 0), (first, second))
            self.assertEqual(1, conn.execute("select count(*) from project_operations").fetchone()[0])
            self.assertEqual(1, conn.execute("select count(*) from database_inventory").fetchone()[0])
            self.assertEqual("ok", conn.execute("pragma integrity_check").fetchone()[0])
            self.assertEqual([], conn.execute("pragma foreign_key_check").fetchall())


if __name__ == "__main__":
    unittest.main()
