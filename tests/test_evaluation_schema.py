"""The public evaluation schemas contain no study participants or measurements."""
from contextlib import closing
from pathlib import Path
import sqlite3
import unittest

from tools.skill_evaluation import paired_findings, revision_metrics


class EvaluationSchemaTests(unittest.TestCase):
    def test_only_empty_tables_are_created(self):
        folder = Path(__file__).resolve().parents[1] / "tools/skill_evaluation"
        scripts = sorted(folder.glob("*.sql"))
        self.assertEqual(len(scripts), 5)
        with closing(sqlite3.connect(":memory:")) as conn:
            conn.execute("PRAGMA foreign_keys=ON")
            for script in scripts:
                conn.executescript(script.read_text())
            tables = conn.execute("SELECT name FROM sqlite_schema WHERE type='table'").fetchall()
            self.assertTrue(tables)
            for (name,) in tables:
                self.assertEqual(conn.execute('SELECT count(*) FROM "' + name + '"').fetchone(), (0,))
            self.assertIsNone(conn.execute("PRAGMA foreign_key_check").fetchone())
            self.assertEqual(conn.execute("PRAGMA integrity_check").fetchall(), [("ok",)])

    def test_matching_order(self):
        self.assertEqual(tuple(paired_findings.ARMS), tuple(revision_metrics.ARMS))
