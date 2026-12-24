from pathlib import Path
import sqlite3
import unittest

from tools.install_git_purity import register_service


class InstallGitPurityTests(unittest.TestCase):
    def setUp(self):
        self.connection=sqlite3.connect(':memory:')
        self.connection.row_factory=sqlite3.Row
        self.connection.execute('''CREATE TABLE services(
          service_id TEXT PRIMARY KEY,project_id INTEGER,host_id TEXT,name TEXT NOT NULL,scope TEXT,unit TEXT,
          runtime_path TEXT,state TEXT,purpose TEXT,source_ref TEXT,source_kind TEXT NOT NULL DEFAULT 'manual',last_seen TEXT)''')
        self.addCleanup(self.connection.close)

    def test_register_service_preserves_newer_provenance_columns(self):
        self.connection.execute("INSERT INTO services VALUES('mv-git-sync',23,'H1','old','user','old.timer','old','old','old','old','observed','2026-01-01')")
        register_service(self.connection,23,'H1',Path('/repo'))
        row=self.connection.execute("SELECT * FROM services WHERE service_id='mv-git-sync'").fetchone()
        self.assertEqual(row['runtime_path'],'/repo/tools/git_purity_cycle.py')
        self.assertEqual(row['state'],'enabled')
        self.assertEqual(row['source_kind'],'observed')
        self.assertEqual(row['last_seen'],'2026-01-01')

    def test_register_service_insert_and_identity_guard(self):
        register_service(self.connection,23,'H1',Path('/repo'))
        row=self.connection.execute("SELECT * FROM services WHERE service_id='mv-git-sync'").fetchone()
        self.assertEqual((row['project_id'],row['host_id'],row['source_kind']),(23,'H1','manual'))
        with self.assertRaisesRegex(ValueError,'ownership conflict'):
            register_service(self.connection,24,'H1',Path('/repo'))


if __name__=='__main__':unittest.main()
