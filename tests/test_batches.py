import concurrent.futures
from contextlib import redirect_stdout
import io
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

from ai.batches import Batches, dispatch, review_digest, schema_errors, issue_lifecycle
from ai.prompt_codex import Registry, dispatch as prompt_dispatch


DESCRIPTION = 'Raggruppa le verifiche dello stesso archivio condiviso.'


class BatchTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.db = Path(self.temp.name) / 'vault.sqlite'
        with sqlite3.connect(self.db) as c:
            c.executescript('CREATE TABLE projects(project_id INTEGER PRIMARY KEY); INSERT INTO projects VALUES(23),(42);')
        self.r = Registry(self.db)
        self.r.migrate()
        self.b = Batches(self.r)

    def payload(self, key, project=23, title='Titolo originale del lavoro da preservare esattamente'):
        return dict(request_key=key, project_id=project, title=title, human_description=DESCRIPTION,
                    prompt_body='Corpo esatto\r\n'+key, is_goal=True, model='gpt-6',
                    reasoning='medium', megavault_mode='STRICT', origin='codex')

    def create(self, key, **kwargs):
        return self.r.create(self.payload(key, **kwargs))

    def expectations(self, *values):
        return {v: self.b.show(v)['updated_at'] for v in values}

    def group(self, count=3):
        prompts = [self.create(str(i), project=42 if i == 1 else 23) for i in range(count)]
        grouped = self.b.mutate('create', request_key='group',
            expected=self.expectations(*(p['batch_id'] for p in prompts)),
            prompts=[p['prompt_id'] for p in prompts], title='Archivio condiviso', description=DESCRIPTION)
        return prompts, grouped

    def dump(self):
        with sqlite3.connect(self.db) as c:
            return '\n'.join(c.iterdump())

    def test_singletons_exact_titles_derived_projects_description_and_retired_ids(self):
        p = self.create('one')
        b = self.b.show(p['batch_id'])
        self.assertEqual(b['title'], p['title'])
        self.assertEqual(b['description'], p['human_description'])
        self.assertEqual(b['project_ids'], [23])
        self.assertFalse(b['description_pending'])
        with self.assertRaisesRegex(ValueError, 'inherited'):
            self.b.mutate('edit', batch=b['batch_id'], title='Riscrittura', description=DESCRIPTION,
                          request_key='edit', expected=self.expectations(b['batch_id']))
        self.r.update('P1', {'status': 'cancelled'})
        self.assertEqual(self.b.catalog()['batches'], [])
        p2 = self.create('two')
        self.assertEqual(p2['prompt_id'], 'P2')
        self.assertEqual(p2['batch_id'], 'B2')
        self.assertIsNone(self.r.show('P1')['batch_id'])

    def test_multi_metadata_atomic_move_immutable_prompts_and_dependencies_cleanup(self):
        prompts, grouped = self.group()
        bid = grouped['batch_id']
        self.assertEqual(grouped['project_ids'], [23, 42])
        self.assertEqual(grouped['prompt_count'], 3)
        self.assertEqual(len(self.b.catalog()['batches']), 1)
        self.b.mutate('dependencies', batch=bid, edges=[['P1', 'P2'], ['P2', 'P3']],
                      request_key='edges', expected=self.expectations(bid))
        old_stamp = self.b.show(bid)['updated_at']
        moved = self.b.mutate('move', prompts=['P2'], request_key='split', expected=self.expectations(bid))
        self.assertEqual(moved['title'], prompts[1]['title'])
        after = self.b.show(bid)
        self.assertNotEqual(after['updated_at'], old_stamp)
        self.assertEqual(after['dependencies'], [])
        self.assertEqual(after['project_ids'], [23])
        for original in prompts:
            current = self.r.show(original['prompt_id'])
            for key in ('prompt_body', 'prompt_sha256', 'registration_sha256', 'status', 'description_metadata', 'title'):
                self.assertEqual(current[key], original[key])
        before = self.dump()
        with self.assertRaisesRegex(ValueError, '1..5 words'):
            self.b.mutate('move', batch=bid, prompts=['P2'], title='Uno due tre quattro cinque sei', description=DESCRIPTION,
                          request_key='invalid-title', expected=self.expectations(bid, moved['batch_id']))
        self.assertEqual(self.dump(), before)
        self.b.mutate('move', batch=bid, prompts=['P2'], request_key='return', expected=self.expectations(bid, moved['batch_id']))
        with self.assertRaisesRegex(ValueError, 'unknown batch'):
            self.b.show(moved['batch_id'])

    def test_dag_deterministic_parallel_layers_cycles_self_and_cross_batch(self):
        _, b = self.group(4)
        bid = b['batch_id']
        self.b.mutate('dependencies', batch=bid, edges=[['P1', 'P3'], ['P2', 'P3'], ['P3', 'P4']],
                      request_key='dag', expected=self.expectations(bid))
        self.assertEqual(self.b.show(bid)['parallel_layers'], [['P1', 'P2'], ['P3'], ['P4']])
        for key, edges in [('cycle', [['P1', 'P2'], ['P2', 'P1']]), ('self', [['P1', 'P1']])]:
            before = self.dump()
            with self.assertRaises(sqlite3.IntegrityError):
                self.b.mutate('dependencies', batch=bid, edges=edges, request_key=key, expected=self.expectations(bid))
            self.assertEqual(self.dump(), before)
        outside = self.create('outside')
        with self.assertRaises(sqlite3.IntegrityError):
            self.b.mutate('dependencies', batch=bid, edges=[['P1', outside['prompt_id']]], request_key='outside', expected=self.expectations(bid))
        self.b.mutate('dependencies', batch=bid, edges=[], request_key='parallel', expected=self.expectations(bid))
        self.assertEqual(self.b.show(bid)['parallel_layers'], [['P1', 'P2', 'P3', 'P4']])

    def test_batch_deletion_preserves_rows_bindings_and_audits_workers(self):
        prompts, b = self.group()
        bid = b['batch_id']
        self.r.update('P1', {'status': 'launched'})
        cid = '11111111-1111-4111-8111-111111111111'
        self.r.bind('P1', cid)
        self.b.mutate('dependencies', batch=bid, edges=[['P1', 'P2']], request_key='edges', expected=self.expectations(bid))
        request = dict(batch=bid, request_key='delete', expected=self.expectations(bid))
        receipt = self.b.mutate('delete', **request)
        self.assertEqual(receipt['cancelled_prompts'], ['P1', 'P2', 'P3'])
        self.assertEqual(receipt['potentially_active_workers'], ['P1'])
        self.assertFalse(receipt['worker_stop_verified'])
        self.assertEqual(receipt, self.b.mutate('delete', **request))
        with sqlite3.connect(self.db) as c:
            for table in ('batch_members', 'batches', 'batch_dependencies'):
                self.assertEqual(c.execute('SELECT count(*) FROM '+table).fetchone()[0], 0)
            self.assertEqual(c.execute('SELECT count(*) FROM prompt_codex').fetchone()[0], 3)
            audit = c.execute('SELECT prompt_ids_json FROM batch_deletions').fetchone()[0]
            self.assertEqual(json.loads(audit), receipt['cancelled_prompts'])
            self.assertIsNone(c.execute('PRAGMA foreign_key_check').fetchone())
        self.assertEqual(self.r.show('P1')['chat_ids'], [cid])
        for original in prompts:
            current = self.r.show(original['prompt_id'])
            self.assertEqual(current['status'], 'cancelled')
            self.assertEqual(current['prompt_body'], original['prompt_body'])
        self.assertGreater(int(self.create('next')['batch_id'][1:]), int(bid[1:]))

    def test_direct_cancel_and_external_descendants_are_atomic(self):
        _, b = self.group()
        bid = b['batch_id']
        child = self.payload('child')
        child.update(parent_prompt_id='P1', prompt_kind='steer')
        self.r.create(child)
        before = self.dump()
        with self.assertRaisesRegex(ValueError, 'outside batch'):
            self.b.mutate('delete', batch=bid, request_key='guard', expected=self.expectations(bid))
        self.assertEqual(self.dump(), before)
        self.r.update('P4', {'status': 'cancelled'})
        self.b.mutate('dependencies', batch=bid, edges=[['P1', 'P2']], request_key='edges', expected=self.expectations(bid))
        stamp = self.b.show(bid)['updated_at']
        self.r.update('P2', {'status': 'cancelled'})
        after = self.b.show(bid)
        self.assertEqual(after['dependencies'], [])
        self.assertNotEqual(stamp, after['updated_at'])
        self.assertEqual(after['prompt_count'], 2)

    def test_cardinality_fk_and_transaction_rollback(self):
        p = self.create('one')
        before = self.dump()
        with self.assertRaisesRegex(ValueError, 'empty batch'):
            with self.r.writer() as c:
                c.execute("INSERT INTO batches(created_at,updated_at) VALUES('x','x')")
        self.assertEqual(before, self.dump())
        with self.assertRaisesRegex(sqlite3.IntegrityError, 'move active'):
            with self.r.writer() as c:
                c.execute('DELETE FROM batch_members WHERE prompt_id=1')
        self.assertEqual(before, self.dump())
        with self.assertRaises(sqlite3.IntegrityError):
            with self.r.writer() as c:
                c.execute('UPDATE batch_members SET batch_id=999 WHERE prompt_id=1')
        with patch.object(self.r, '_set_description', side_effect=RuntimeError('crash before commit')):
            with self.assertRaises(RuntimeError):
                self.create('rollback')
        self.assertEqual(before, self.dump())
        self.assertEqual(self.create('after')['prompt_id'], 'P2')
        with self.r.writer() as c:
            self.assertEqual(schema_errors(c), [])

    def test_delete_parent_and_children_together_keeps_cancelled_records_valid(self):
        first=self.create('parent')
        child=self.payload('child');child.update(parent_prompt_id='P1',prompt_kind='steer')
        second=self.r.create(child)
        batch=self.b.mutate('create',prompts=['P1','P2'],title='Lavoro e correzione',description=DESCRIPTION,
            expected=self.expectations(first['batch_id'],second['batch_id']),request_key='family')
        self.b.mutate('delete',batch=batch['batch_id'],request_key='family-delete',expected=self.expectations(batch['batch_id']))
        self.assertTrue(self.r.show('P1')['verification']['VALID'])
        self.assertTrue(self.r.show('P2')['verification']['VALID'])

    def test_creation_review_reuse_abort_and_stale_catalog_before_allocation(self):
        with self.r.writer() as c:
            empty_review = review_digest(c)
        p1 = self.r.create(self.payload('one'), batch_review=empty_review)
        before = self.dump()
        with self.assertRaisesRegex(ValueError, 'catalog changed'):
            self.r.create(self.payload('stale'), batch_review=empty_review)
        self.assertEqual(before, self.dump())
        self.assertEqual(self.r.create({}, batch_choice='abort'), {'aborted': True, 'allocated': False})
        self.assertEqual(before, self.dump())
        bid = p1['batch_id']
        options = dict(batch=bid, batch_choice='reuse', batch_review=self.b.catalog()['review_sha256'],
                       expected_batch=self.b.show(bid)['updated_at'], batch_title='Archivio unico', batch_description=DESCRIPTION)
        p2 = self.r.create(self.payload('two'), **options)
        self.assertEqual(p2['batch_id'], bid)
        self.assertEqual(self.b.show(bid)['prompt_count'], 2)
        self.assertEqual(self.r.create(self.payload('two'), **options)['prompt_id'], 'P2')
        with self.assertRaisesRegex(ValueError, 'batch choice conflict'):
            self.r.create(self.payload('two'))
        options.update(batch_review=self.b.catalog()['review_sha256'])
        with self.assertRaisesRegex(ValueError, 'stale batch'):
            self.r.create(self.payload('three'), **options)
        self.assertEqual(self.create('after')['prompt_id'], 'P3')

    def test_canonical_api_requires_review_and_missing_schema_blocks_launch(self):
        # MV2.2 freezes canonical Pn allocation regardless of historical
        # review receipts; test fixtures can still recreate old archives.
        with patch('ai.prompt_codex.is_canonical_database', return_value=True):
            with self.assertRaisesRegex(ValueError,'retired'):
                self.create('unreviewed')
            with self.assertRaisesRegex(ValueError,'retired'):
                self.r.create(self.payload('reviewed'),batch_review=self.b.catalog()['review_sha256'])
        p=self.r.create(self.payload('reviewed'),batch_review=self.b.catalog()['review_sha256'])
        self.assertEqual(p['prompt_id'],'P1')
        with sqlite3.connect(self.db) as c:
            for (name,) in c.execute("SELECT name FROM sqlite_master WHERE type='trigger' AND name LIKE 'batch_%'").fetchall():
                c.execute('DROP TRIGGER '+name)
            for table in ('batch_dependencies','batch_members','batch_requests','batch_deletions','batch_prompt_creations','batches'):
                c.execute('DROP TABLE '+table)
        current=self.r.show('P1')
        self.assertFalse(current['verification']['VALID'])
        with patch('ai.prompt_protocol.resolve',return_value={'test':True}),redirect_stdout(io.StringIO()):
            self.assertEqual(prompt_dispatch(['prompt','launch','P1','--chat-id','11111111-1111-4111-8111-111111111111'],self.db),2)
        self.assertEqual(self.r.show('P1')['status'],'registered')

    def test_queue_uses_github_owner_keeps_launched_and_unknown_without_bodies(self):
        first = self.create('one')
        second = self.create('two')
        self.r.update('P1', {'status': 'launched', 'github_issue_ref': 'https://github.com/a/b/issues/1'})
        self.r.update('P2', {'github_issue_ref': 'https://github.com/a/b/issues/2'})
        self.create('unknown')
        catalog = self.b.catalog(queued=True, lifecycle=lambda url: 'concluded' if url.endswith('/1') else 'queued')
        self.assertEqual([b['batch_id'] for b in catalog['batches']], [second['batch_id'], 'B3'])
        self.assertEqual(catalog['batches'][1]['queue_evidence'], 'uncertain')
        self.assertNotIn('prompt_body', json.dumps(catalog))
        uncertain = self.b.catalog(queued=True, lifecycle=lambda url: 'uncertain')
        self.assertEqual(len(uncertain['batches']), 3)
        self.assertIn(first['batch_id'], [b['batch_id'] for b in uncertain['batches']])

    def test_concurrent_moves_cancel_launch_delete_and_idempotence(self):
        prompts, grouped = self.group(2)
        bid = grouped['batch_id']
        request = dict(batch=bid, title='Nuovo archivio', description=DESCRIPTION,
                       expected=self.expectations(bid), request_key='same-edit')
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
            results = list(pool.map(lambda _: self.b.mutate('edit', **request), range(4)))
        self.assertTrue(all(r == results[0] for r in results))
        stale = request['expected']
        with self.assertRaisesRegex(ValueError, 'stale'):
            self.b.mutate('edit', batch=bid, title='Altro archivio', description=DESCRIPTION, expected=stale, request_key='stale')
        with self.assertRaisesRegex(ValueError, 'conflict'):
            self.b.mutate('edit', **dict(request, title='Altro archivio'))
        expected = self.expectations(bid)
        def run(name):
            try:
                if name == 'launch':
                    self.r.update('P1', {'status': 'launched'})
                elif name == 'move':
                    self.b.mutate('move', prompts=['P1'], expected=expected, request_key='race-move')
                elif name == 'cancel':
                    self.r.update('P2', {'status': 'cancelled'})
                elif name == 'create':
                    self.create('race-create')
                else:
                    self.b.mutate('delete', batch=bid, expected=expected, request_key='race-delete')
                return 'ok'
            except (ValueError, sqlite3.IntegrityError):
                return 'guarded'
        with concurrent.futures.ThreadPoolExecutor(max_workers=5) as pool:
            results = list(pool.map(run, ['launch', 'move', 'cancel', 'delete', 'create']))
        self.assertIn('ok', results)
        with self.r.writer() as c:
            self.assertIsNone(c.execute('PRAGMA foreign_key_check').fetchone())

    def test_explicit_reconcile_preserves_status_and_requires_review(self):
        first = self.create('one')
        second = self.create('two')
        self.r.update('P1', {'status': 'launched'})
        request = dict(batch=first['batch_id'], prompts=['P2'], title='Archivio condiviso', description=DESCRIPTION,
            expected=self.expectations(first['batch_id'], second['batch_id']), request_key='reconcile')
        with self.assertRaisesRegex(ValueError, 'unreviewed'):
            self.b.mutate('reconcile', review='stale', **request)
        result = self.b.mutate('reconcile', review=self.b.catalog()['review_sha256'], **request)
        self.assertEqual(result['prompt_count'], 2)
        self.assertEqual(self.r.show('P1')['status'], 'launched')
        self.assertEqual(self.r.show('P2')['status'], 'registered')

    def test_batch_cli_and_creation_abort_no_id(self):
        first = self.create('one')
        output = io.StringIO()
        with redirect_stdout(output):
            self.assertEqual(dispatch(['batch', 'plan', first['batch_id']], self.db), 0)
        self.assertEqual(json.loads(output.getvalue())['parallel_layers'], [['P1']])
        body = Path(self.temp.name)/'body.txt'; body.write_text('Corpo della verifica')
        description = Path(self.temp.name)/'description.txt'; description.write_text(DESCRIPTION)
        args = ['prompt', 'create', '--request-key', 'abort-cli', '--project-id', '23', '--title', 'Titolo',
                '--prompt-file', str(body), '--description-file', str(description), '--goal', 'true',
                '--model', 'gpt-6', '--reasoning', 'medium', '--megavault-mode', 'STRICT',
                '--batch-review', self.b.catalog()['review_sha256'], '--batch-choice', 'abort']
        with patch('ai.prompt_protocol.resolve', return_value={'test': True}), redirect_stdout(io.StringIO()):
            self.assertEqual(prompt_dispatch(args, self.db), 0)
        self.assertEqual(self.create('after')['prompt_id'], 'P2')

    def test_owner_issue_evidence_is_transient_validated_and_fail_uncertain(self):
        from subprocess import CompletedProcess, TimeoutExpired
        url='https://github.com/a/b/issues/12'
        for payload, expected in [({'html_url':url,'state':'closed','state_reason':'completed'},'concluded'),
                                  ({'html_url':url,'state':'closed','state_reason':None},'uncertain'),
                                  ({'html_url':url,'state':'open'},'queued'),
                                  ({'html_url':'https://github.com/other/repo/issues/12','state':'closed','state_reason':'completed'},'uncertain')]:
            with patch('ai.batches.subprocess.run',return_value=CompletedProcess([],0,json.dumps(payload))):
                self.assertEqual(issue_lifecycle(url),expected)
        with patch('ai.batches.subprocess.run',side_effect=TimeoutExpired('gh',15)):
            self.assertEqual(issue_lifecycle(url),'uncertain')
        self.assertEqual(issue_lifecycle(None),'uncertain')

    def test_migration_failure_rolls_back_schema_and_retains_verified_backup(self):
        other=Path(self.temp.name)/'old.sqlite'
        with sqlite3.connect(other) as c:
            c.executescript('CREATE TABLE projects(project_id INTEGER PRIMARY KEY); INSERT INTO projects VALUES(23);')
        backups=[]
        from ai.prompt_analysis import backup_before_migration
        def preserve(path,c):
            backup=backup_before_migration(path,c);backups.append(backup)
            return backup
        with patch('ai.prompt_analysis.backup_before_migration',side_effect=preserve), patch('ai.batches.migrate',side_effect=RuntimeError('synthetic migration interruption')):
            with self.assertRaises(RuntimeError):Registry(other).migrate()
        self.addCleanup(backups[0].unlink)
        with sqlite3.connect(other) as c:
            self.assertEqual(c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall(),[('projects',)])
        with sqlite3.connect(backups[0]) as c:
            self.assertEqual(c.execute('PRAGMA integrity_check').fetchone()[0],'ok')

    def test_database_triggers_protect_cardinality_for_older_writer(self):
        # Old insert/update code cannot commit an orphan after migration.
        with self.r.writer() as c:
            p=self.payload('old-code')
            c.execute('''INSERT INTO prompt_codex(request_key,project_id,title,prompt_body,
                registration_sha256,prompt_sha256,is_goal,model,reasoning,megavault_mode,reserved_at,updated_at)
                VALUES(?,?,?,?,?,?,?,?,?,?,?,?)''',('old-code',23,p['title'],p['prompt_body'],'a'*64,'b'*64,1,'gpt-6','medium','STRICT','2026-10-16T00:00:00+00:00','2026-10-16T00:00:00+00:00'))
            self.assertEqual(c.execute('SELECT count(*) FROM batch_members').fetchone()[0],1)
        with self.r.writer() as c:
            c.execute("UPDATE prompt_codex SET status='cancelled' WHERE id=1")
            self.assertEqual(c.execute('SELECT count(*) FROM batch_members').fetchone()[0],0)
        with self.r.writer() as c:
            c.execute("UPDATE prompt_codex SET status='registered' WHERE id=1")
            self.assertEqual(c.execute('SELECT count(*) FROM batch_members').fetchone()[0],1)

    def test_legacy_migration_backup_idempotence_no_invented_description(self):
        first = self.create('one'); self.create('two')
        self.r.update('P2', {'status': 'cancelled'})
        # Reproduce a pre-Batch registry, retaining all original tables and IDs.
        with sqlite3.connect(self.db) as c:
            for (name,) in c.execute("SELECT name FROM sqlite_master WHERE type='trigger' AND name LIKE 'batch_%'").fetchall():
                c.execute('DROP TRIGGER '+name)
            for table in ('batch_dependencies', 'batch_members', 'batch_requests', 'batch_deletions', 'batch_prompt_creations', 'batches'):
                c.execute('DROP TABLE '+table)
            c.execute('DROP TABLE prompt_codex_descriptions')
            original = c.execute('SELECT * FROM prompt_codex ORDER BY id').fetchall()
            pseq = c.execute("SELECT seq FROM sqlite_sequence WHERE name='prompt_codex'").fetchone()[0]
        result = self.r.migrate()
        backup = Path(result['backup']); self.addCleanup(backup.unlink)
        self.assertEqual(backup.stat().st_mode & 0o777, 0o600)
        with sqlite3.connect(backup) as c:
            self.assertIsNone(c.execute("SELECT name FROM sqlite_master WHERE name='batches'").fetchone())
            self.assertEqual(c.execute('PRAGMA integrity_check').fetchone()[0], 'ok')
        with sqlite3.connect(self.db) as c:
            self.assertEqual(original, c.execute('SELECT * FROM prompt_codex ORDER BY id').fetchall())
            self.assertEqual(pseq, c.execute("SELECT seq FROM sqlite_sequence WHERE name='prompt_codex'").fetchone()[0])
        after = self.dump()
        self.assertIsNone(self.r.migrate()['backup'])
        self.assertEqual(after, self.dump())
        b = self.b.catalog()['batches'][0]
        self.assertEqual(b['title'], first['title'])
        self.assertIsNone(b['description'])
        self.assertTrue(b['description_pending'])
        self.assertIsNone(self.r.show('P2')['batch_id'])


if __name__ == '__main__':
    unittest.main()
