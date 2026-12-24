import sqlite3
import unittest
from ai import megavault_core, prompt_id_schema, sqlite_schema_utils


class PromptIdSchemaCapsuleTests(unittest.TestCase):
    def test_legacy_entrypoints_share_canonical_implementations(self):
        self.assertIs(megavault_core.ensure_prompt_id_schema,prompt_id_schema.ensure_prompt_id_schema)
        self.assertIs(megavault_core.execute_statements,sqlite_schema_utils.execute_statements)

    def test_schema_bootstrap_idempotent_with_foreign_keys(self):
        with sqlite3.connect(':memory:') as db:
            db.execute('PRAGMA foreign_keys=ON')
            db.execute('CREATE TABLE projects(project_id INTEGER PRIMARY KEY)')
            self.assertTrue(prompt_id_schema.ensure_prompt_id_schema(db))
            self.assertFalse(prompt_id_schema.ensure_prompt_id_schema(db))
            triggers={r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='trigger'")}
            self.assertIn('prompt_id_identity_immutable',triggers)
            self.assertIn('prompt_id_event_state_change',triggers)


if __name__ == '__main__':
    unittest.main()
