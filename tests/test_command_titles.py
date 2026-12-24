import json
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest import mock

from ai import command_catalog as catalog, command_titles as titles
import test_command_catalog


class CommandTitleTests(unittest.TestCase):
    def test_backed_up_migration_retry_guards_and_preserves_every_other_field(self):
        helper = test_command_catalog.CommandCatalogTests()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            db = helper.fixture(root)
            event = helper.event(root, helper.write_manifest(root, helper.manifest()), 'outbox')
            catalog.ingest_events(db, [event])
            with sqlite3.connect(db) as conn:
                conn.row_factory = sqlite3.Row
                conn.execute('drop trigger command_title_after_insert')
                conn.execute('drop trigger command_title_preserve')
                conn.execute('alter table project_operations drop column display_title')
                conn.execute("update project_operations set enabled_status='disabled',execution_allowed=0")
                before = dict(conn.execute('select * from project_operations').fetchone())
                titles.installation.create_tables(conn)
                conn.execute('INSERT INTO private_command_title VALUES(?,?,?)',
                             (1, titles.definition_hash(before), 'Consulta stato progetto'))
            with mock.patch('ai.inventory_bootstrap.BACKUP_DIR', root / 'backups'):
                receipt = titles.migrate_titles(db)
                self.assertEqual(('PASS', 1), (receipt['status'], receipt['updated']))
                with closing(sqlite3.connect(receipt['backup'])) as saved:
                    self.assertEqual('ok', saved.execute('pragma integrity_check').fetchone()[0])
                self.assertEqual(0o600, Path(receipt['backup']).stat().st_mode & 0o777)
                retry = titles.migrate_titles(db)
                self.assertEqual((0, None), (retry['updated'], retry['backup']))
            with sqlite3.connect(db) as conn:
                conn.row_factory = sqlite3.Row
                after = dict(conn.execute('select * from project_operations').fetchone())
                self.assertEqual('Consulta stato progetto', after.pop('display_title'))
                self.assertEqual(before, after)
                conn.execute("update project_operations set display_title=''")
                self.assertEqual('Consulta stato progetto', conn.execute('select display_title from project_operations').fetchone()[0])

    def test_manifest_explicit_title_and_legacy_update_preserve_identity(self):
        helper = test_command_catalog.CommandCatalogTests()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); db = helper.fixture(root)
            data = helper.manifest()
            data['commands'][0]['display_title'] = 'Consulta stato progetto'
            manifest = helper.write_manifest(root, data)
            first = helper.event(root, manifest, 'first')
            tampered = json.loads(first.read_text())
            tampered['payload']['display_title'] = 'Altra etichetta leggibile'
            with self.assertRaisesRegex(ValueError, 'event_payload_digest_mismatch'):
                catalog.validate_event(tampered)
            catalog.ingest_events(db, [first])
            self.assertEqual(1, catalog.ingest_events(db, [first])['duplicate'])
            with sqlite3.connect(db) as conn:
                original_digest = conn.execute('select source_digest from project_operations').fetchone()[0]
                conn.execute('update project_operations set execution_allowed=1')
            data['commands'][0]['display_title'] = 'Leggi stato progetto'
            manifest.write_text(json.dumps(data))
            catalog.ingest_events(db, [helper.event(root, manifest, 'retitle')])
            with sqlite3.connect(db) as conn:
                self.assertEqual((original_digest, 1), conn.execute('select source_digest,execution_allowed from project_operations').fetchone())
            manifest.write_text(json.dumps(helper.manifest(description='Updated definition.')))
            catalog.ingest_events(db, [helper.event(root, manifest, 'second')])
            with sqlite3.connect(db) as conn:
                self.assertEqual([(1, 'Leggi stato progetto')], conn.execute('select operation_id,display_title from project_operations').fetchall())
            for value in ('', 'inspect_state', 'CMD1', 'Titolo\ncon riga'):
                data['commands'][0]['display_title'] = value
                with self.assertRaisesRegex(ValueError, 'display_title_invalid'):
                    catalog.validate_manifest_data(data)

    def test_unknown_seed_cannot_retitle_a_changed_operation(self):
        helper = test_command_catalog.CommandCatalogTests()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            db = helper.fixture(root)
            event = helper.event(root, helper.write_manifest(root, helper.manifest()), 'outbox')
            catalog.ingest_events(db, [event])
            with closing(sqlite3.connect(db)) as conn, conn:
                conn.execute('BEGIN')
                titles.installation.create_tables(conn)
                conn.execute('INSERT INTO private_command_title VALUES(?,?,?)',
                             (1, '0' * 64, 'Leggi inventario'))
            with self.assertRaisesRegex(ValueError, 'title_definition_changed'):
                titles.migrate_titles(db)
            with closing(sqlite3.connect(db)) as conn:
                self.assertEqual('Comando registrato · CMD1',
                                 conn.execute('SELECT display_title FROM project_operations').fetchone()[0])

    def test_new_legacy_command_gets_neutral_title_without_name_guess(self):
        helper = test_command_catalog.CommandCatalogTests()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); db = helper.fixture(root)
            event = helper.event(root, helper.write_manifest(root, helper.manifest()), 'outbox')
            catalog.ingest_events(db, [event])
            with sqlite3.connect(db) as conn:
                self.assertEqual('Comando registrato · CMD1', conn.execute('select display_title from project_operations').fetchone()[0])


if __name__ == '__main__':
    unittest.main()
