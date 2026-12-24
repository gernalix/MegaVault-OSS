"""Quota views must remain in the example-metrics database only."""
import sqlite3
import unittest

from ai.megavault_core import foreign_owner_view_errors, retire_orphaned_quota_views


class ForeignOwnerViewTests(unittest.TestCase):
    def test_rejects_both_orphaned_views(self):
        with sqlite3.connect(":memory:") as db:
            db.execute("CREATE VIEW quota_overview AS SELECT * FROM quota_snapshots")
            db.execute("CREATE VIEW quota_diagnostics AS SELECT * FROM quota_snapshots")
            self.assertEqual(
                ["foreign-owner quota view in MegaVault: quota_overview",
                 "foreign-owner quota view in MegaVault: quota_diagnostics"],
                foreign_owner_view_errors(db),
            )

    def test_allows_normal_megavault_views(self):
        with sqlite3.connect(":memory:") as db:
            db.execute("CREATE VIEW project_index AS SELECT 1 AS project_id")
            self.assertEqual([], foreign_owner_view_errors(db))


    def test_migration_removes_only_orphaned_views(self):
        with sqlite3.connect(":memory:") as db:
            db.execute("CREATE VIEW quota_overview AS SELECT * FROM quota_snapshots")
            db.execute("CREATE VIEW quota_diagnostics AS SELECT * FROM quota_snapshots")
            db.execute("CREATE VIEW own_view AS SELECT 1 AS value")
            self.assertTrue(retire_orphaned_quota_views(db))
            self.assertFalse(retire_orphaned_quota_views(db))
            self.assertEqual([], foreign_owner_view_errors(db))
            self.assertEqual(1, db.execute("SELECT value FROM own_view").fetchone()[0])

    def test_migration_preserves_unexpected_view(self):
        with sqlite3.connect(":memory:") as db:
            db.execute("CREATE VIEW quota_overview AS SELECT 1")
            with self.assertRaisesRegex(ValueError, "unexpected"):
                retire_orphaned_quota_views(db)
            self.assertEqual(1, db.execute("SELECT * FROM quota_overview").fetchone()[0])


if __name__ == "__main__":
    unittest.main()
