import json
import base64
import hashlib
import gzip
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from ai.prompt_codex import Registry, SCHEMA, dispatch
from ai.prompt_analysis import Analysis, LocalSource, connection, ensure_schema, safe_text, CREDENTIAL_ASSIGNMENT


class AnalysisTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name); self.db = self.root/'vault.sqlite'
        with connection(self.db) as c:
            c.executescript('CREATE TABLE projects(project_id INTEGER PRIMARY KEY); INSERT INTO projects VALUES(23); CREATE TABLE prompt_id_registry(id INTEGER PRIMARY KEY,body TEXT);')
            c.executemany('INSERT INTO prompt_id_registry VALUES(?,?)', [(100000+i,'legacy-'+str(i)) for i in range(347)])
            c.executescript(SCHEMA)
        self.r = Registry(self.db)
        self.backup = self.r.migrate()['backup']
        self.home = self.root/'codex'; self.home.mkdir()
        self.path = self.home/'rollout-test.jsonl'
        with connection(self.home/'state_5.sqlite') as c:
            c.execute('CREATE TABLE threads(id TEXT PRIMARY KEY,rollout_path TEXT)')
            c.execute('INSERT INTO threads VALUES(?,?)',('11111111-1111-4111-8111-111111111111',str(self.path)))
        self.archive_index = self.root/'missing-archive.sqlite'
        self.a = Analysis(self.r, LocalSource(self.home, self.archive_index))
        for n in range(1,4):
            self.r.create(dict(request_key=str(n),project_id=23,title='Test',human_description='Esegue il lavoro descritto nel prompt di questa verifica.',prompt_body='body',is_goal=True,model='gpt-6',reasoning='medium',megavault_mode='STRICT'))
        self.r.update('P1',{'status':'launched','codex_deeplink':'codex://threads/11111111-1111-4111-8111-111111111111'})
        self.events = [
            {'type':'session_meta','payload':{'id':'11111111-1111-4111-8111-111111111111'}},
            self.event('task_started',turn_id='turn-one'),
            self.event('item_completed',turn_id='turn-one',thread_id='11111111-1111-4111-8111-111111111111',item={'type':'Reasoning','text':'PRIVATE_REASONING_CANARY'}),
            self.event('item_completed',turn_id='turn-one',thread_id='11111111-1111-4111-8111-111111111111',item={'type':'CommandExecution','aggregated_output':'password=PRIVATE_TOOL_CANARY'}),
            self.message('commentary','A visible bottleneck and technical evidence.'),
            self.message('final_answer','P1 — PASS — Test\nCompleted with targeted tests.'),
            self.event('task_complete',turn_id='turn-one'),
        ]
        self.write()

    def event(self, kind, **kw):
        return {'type':'event_msg','payload':{'type':kind,**kw}}

    def message(self, phase, text):
        return self.event('item_completed',turn_id='turn-one',thread_id='11111111-1111-4111-8111-111111111111',item={'type':'AgentMessage','id':'msg-'+phase,'phase':phase,'content':[{'type':'Text','text':text}]})

    def write(self):
        self.path.write_text(''.join(json.dumps(e)+'\n' for e in self.events))

    def image_message(self, data=b'\x89PNG\r\n\x1a\npublic-image', **image_fields):
        image={'type':'input_image','detail':'high','image_url':'data:image/png;base64,'+base64.b64encode(data).decode()}
        image.update(image_fields)
        return {'type':'response_item','payload':{'type':'message','role':'user','content':[
            {'type':'input_text','text':'Text before image.'}, image,
            {'type':'input_text','text':'Text after image.'},
        ]}}

    def payload(self, count=1):
        export = self.a.export('P1')
        return {'source_sha256':export['source_sha256'],'findings':[dict(finding_key='item-'+str(i),category='bottleneck',severity='medium',description='Observed avoidable wait',recommended_action='Use bounded event waiting',evidence_ref=export['messages'][0]['ref']) for i in range(count)]}

    def prose_review(self, text, ref=None, occurrence=0):
        match = list(CREDENTIAL_ASSIGNMENT.finditer(text))[occurrence]
        return {'message_sha256': hashlib.sha256(text.encode()).hexdigest(),
                'span_start': match.start(), 'span_end': match.end(),
                'span_sha256': hashlib.sha256(match[0].encode()).hexdigest(),
                'public_word': match['value'], 'reason': 'public_prose',
                'evidence_ref': ref or 'codex://threads/11111111-1111-4111-8111-111111111111#L5'}

    def test_explicit_prose_review_preserves_source_and_default_refusal(self):
        text = 'Non eseguire unlock: potrebbe stampare un token: preparo un passaggio protetto.'
        self.events[4] = self.message('commentary', text)
        self.write()
        with self.assertRaisesRegex(ValueError, 'credential-like'):
            self.a.export('P1')
        record = self.prose_review(text)
        source = LocalSource(self.home, self.archive_index, reviewed_prose=[record])
        reviewed = Analysis(self.r, source)
        # Caller mutations do not alter the trusted reader's decisions.
        record['public_word'] = 'il'
        result = reviewed.export('P1')
        self.assertEqual(result['messages'][0]['text'], text)
        reviewed.commit('P1', {'source_sha256': result['source_sha256'], 'findings': []})
        self.events[4] = self.message('commentary', text + ' Changed later.')
        self.write()
        with self.assertRaisesRegex(ValueError, 'credential-like'):
            reviewed.export('P1')
        with self.assertRaisesRegex(ValueError, 'credential-like'):
            reviewed.commit('P1', {'source_sha256': result['source_sha256'], 'findings': []})

    def test_prose_review_requires_exact_span_message_hash_and_locator(self):
        text = 'On the password: il campo was the visible browser field.'
        self.events[4] = self.message('commentary', text)
        self.write()
        original = self.prose_review(text)
        for field, value in [('message_sha256', '0' * 64), ('span_start', 0),
                             ('span_sha256', '0' * 64), ('public_word', 'le'),
                             ('evidence_ref', original['evidence_ref'].replace('#L5', '#L6'))]:
            with self.subTest(field=field):
                record = {**original, field: value}
                source = LocalSource(self.home, self.archive_index, reviewed_prose=[record])
                with self.assertRaisesRegex(ValueError, 'credential-like'):
                    Analysis(self.r, source).export('P1')

    def test_review_never_approves_technical_keys_equalities_or_other_secrets(self):
        for text in ('password=il', 'api_key: il', 'access_token: il', 'credential: il',
                     'authorization: il', 'token:\nil',
                     'token: il and password=fixture-private-value',
                     'token: il and Bearer aaaaaaaaaaaaaa',
                     'token: il and https://{}@example.invalid'.format('user:password'),
                     'token: il and ' + '-----BEGIN ' + 'RSA PRIVATE KEY' + '-----'):
            with self.subTest(text=text):
                record = self.prose_review(text)
                with self.assertRaisesRegex(ValueError, 'credential-like'):
                    safe_text(text, reviewed_prose=[record])
        with self.assertRaisesRegex(ValueError, 'invalid public prose review'):
            safe_text('token: arbitrary-private-value', reviewed_prose=[self.prose_review('token: arbitrary-private-value')])

    def test_prose_reviews_are_bounded_and_reject_malformed_decisions(self):
        record = self.prose_review('token: il')
        for changes in ({'span_start': True}, {'span_end': 100001}, {'public_word': []},
                        {'reason': 'ignore_all'}, {'evidence_ref': 'https://example.invalid'},
                        {'unexpected_override': True}):
            with self.subTest(changes=changes):
                with self.assertRaisesRegex(ValueError, 'invalid public prose review'):
                    LocalSource(self.home, self.archive_index, reviewed_prose=[{**record, **changes}])
        with self.assertRaisesRegex(ValueError, 'excessive'):
            LocalSource(self.home, self.archive_index, reviewed_prose=[record] * 257)

    def test_prose_review_applies_to_original_users_and_response_item_assistants(self):
        text = 'Client secret: il public client identifier is not confidential.'
        ref = 'codex://threads/11111111-1111-4111-8111-111111111111#L5'
        cases = [
            {'type': 'response_item', 'payload': {'type': 'message', 'role': 'user',
             'content': [{'type': 'input_text', 'text': text}]}},
            self.event('user_message', message=text),
            {'type': 'response_item', 'payload': {'type': 'message', 'role': 'assistant',
             'channel': 'commentary', 'content': [{'type': 'output_text', 'text': text}]}},
        ]
        for event in cases:
            with self.subTest(kind=event['type']):
                self.events[4] = event
                self.write()
                source = LocalSource(self.home, self.archive_index, reviewed_prose=[self.prose_review(text, ref)])
                result = Analysis(self.r, source).export('P1')
                self.assertIn(text, [m['text'] for m in result['messages']])
                users = source.read_user_messages({'codex_deeplink': ref.split('#')[0]})
                if event['payload'].get('role') == 'user' or event['payload'].get('type') == 'user_message':
                    self.assertEqual(users['messages'][0]['text'], text)

    def archive_missing_rollout(self):
        archive_root = self.root / 'archive'
        (archive_root / 'index').mkdir(parents=True)
        raw = self.path.read_bytes()
        self.archived_raw = archive_root / 'rollout.jsonl.gz'
        self.archived_raw.write_bytes(gzip.compress(raw))
        self.archive_index = archive_root / 'index' / 'archive.sqlite'
        self.a.source.archive_index = self.archive_index
        with connection(self.home / 'state_5.sqlite') as c:
            c.execute('ALTER TABLE threads ADD COLUMN updated_at INTEGER')
            c.execute('UPDATE threads SET updated_at=1000')
        with connection(self.archive_index) as c:
            c.execute("""CREATE TABLE sessions(session_id TEXT,source_path TEXT,
                source_sha256 TEXT,source_size_bytes INTEGER,status TEXT,
                last_timestamp_utc TEXT,updated_at_utc TEXT,raw_archive_path TEXT,
                raw_archive_sha256 TEXT,raw_archive_size_bytes INTEGER)""")
            c.execute('INSERT INTO sessions VALUES(?,?,?,?,?,?,?,?,?,?)', (
                '11111111-1111-4111-8111-111111111111', str(self.path),
                hashlib.sha256(raw).hexdigest(), len(raw), 'complete',
                '1970-01-01T00:16:40Z', 'now', str(self.archived_raw),
                hashlib.sha256(self.archived_raw.read_bytes()).hexdigest(),
                self.archived_raw.stat().st_size))
        self.path.unlink()

    def test_missing_rollout_uses_verified_archive_without_changing_source(self):
        expected = self.a.export('P1')
        self.archive_missing_rollout()
        index_before = self.archive_index.read_bytes()
        raw_before = self.archived_raw.read_bytes()
        with patch('ai.codex_archive_refs.tempfile.TemporaryDirectory', wraps=tempfile.TemporaryDirectory) as temporary:
            self.assertEqual(self.a.export('P1'), expected)
            self.assertEqual(temporary.call_count, 1)
        self.assertNotIn('PRIVATE_', json.dumps(expected))
        self.assertFalse(self.path.exists())
        self.assertEqual(self.archive_index.read_bytes(), index_before)
        self.assertEqual(self.archived_raw.read_bytes(), raw_before)
        self.assertEqual(len(self.a.queue()['eligible']), 1)
        self.a.commit('P1', {'source_sha256': expected['source_sha256'], 'findings': []})
        self.assertEqual(self.r.chat('11111111-1111-4111-8111-111111111111')['analizzato'], 1)
        self.assertFalse(self.a.queue()['eligible'])

    def test_archive_rejects_stale_ambiguous_incomplete_or_unsafe_metadata(self):
        self.archive_missing_rollout()
        mutations = [
            ("UPDATE sessions SET status='incomplete'", 'incomplete archive'),
            ("UPDATE sessions SET last_timestamp_utc='1970-01-01T00:16:39Z'", 'predates'),
            ("UPDATE sessions SET source_sha256='bad'", 'digest'),
            ("UPDATE sessions SET source_sha256='" + '0' * 64 + "'", 'digest or size'),
            ("UPDATE sessions SET raw_archive_sha256='" + '0' * 64 + "'", 'compressed digest'),
            ("UPDATE sessions SET source_size_bytes=1", 'bounded export size'),
            ("UPDATE sessions SET raw_archive_size_bytes=1", 'compressed size'),
            ("UPDATE sessions SET raw_archive_path='/tmp/outside.jsonl.gz'", 'unsafe'),
            ("UPDATE sessions SET source_path='/tmp/other.jsonl'", 'ownership'),
            ("INSERT INTO sessions SELECT * FROM sessions", 'ambiguous'),
        ]
        snapshot = self.archive_index.read_bytes()
        for sql, reason in mutations:
            with self.subTest(reason=reason):
                self.archive_index.write_bytes(snapshot)
                with connection(self.archive_index) as c:
                    c.execute(sql)
                with self.assertRaisesRegex(ValueError, reason):
                    self.a.export('P1')
                self.assertFalse(self.a.queue()['eligible'])
        self.archive_index.write_bytes(snapshot)
        with connection(self.home / 'state_5.sqlite') as c:
            c.execute('UPDATE threads SET updated_at=NULL')
        with self.assertRaisesRegex(ValueError, 'freshness'):
            self.a.export('P1')

    def test_archive_never_replaces_existing_incomplete_primary(self):
        self.archive_missing_rollout()
        self.events.pop()
        self.write()
        with self.assertRaisesRegex(ValueError, 'not verifiably concluded'):
            self.a.export('P1')
        self.assertFalse(self.a.queue()['eligible'])

    def test_archived_source_keeps_credentials_identity_completion_and_size_guards(self):
        original = list(self.events)
        cases = [
            ([*original[:-2], self.message('final_answer', 'password=fixture-secret'), original[-1]], 'credential-like'),
            ([{'type': 'session_meta', 'payload': {'id': '22222222-2222-4222-8222-222222222222'}}, *original[1:]], 'identity'),
            (original[:-1], 'not verifiably concluded'),
        ]
        for events, reason in cases:
            with self.subTest(reason=reason):
                # Each case has a fresh archive owned by the same fixture path.
                self.events = events
                self.write()
                self.archive_missing_rollout()
                with self.assertRaisesRegex(ValueError, reason):
                    self.a.export('P1')
                # Reuse the next fixture without duplicating schema column names.
                with connection(self.home / 'state_5.sqlite') as c:
                    c.execute('ALTER TABLE threads DROP COLUMN updated_at')
                del self.archived_raw
                import shutil
                shutil.rmtree(self.root / 'archive')
        self.events = original
        self.write()
        self.archive_missing_rollout()
        with patch('ai.prompt_analysis.MAX_ROLLOUT_BYTES', 32):
            with self.assertRaisesRegex(ValueError, 'bounded export size'):
                self.a.export('P1')

    def test_archive_rejects_source_or_primary_changes_during_read(self):
        self.archive_missing_rollout()
        original = self.a.source._read_path
        def restore_primary(row, path):
            result = original(row, path)
            self.write()
            return result
        with patch.object(self.a.source, '_read_path', side_effect=restore_primary):
            with self.assertRaisesRegex(ValueError, 'source changed'):
                self.a.export('P1')
        self.path.unlink()
        def alter_archive(row, path):
            result = original(row, path)
            self.archived_raw.write_bytes(self.archived_raw.read_bytes() + b'x')
            return result
        with patch.object(self.a.source, '_read_path', side_effect=alter_archive):
            with self.assertRaisesRegex(ValueError, 'changed while reading'):
                self.a.export('P1')

    def test_truncated_archived_gzip_is_rejected_and_temporary_copy_removed(self):
        self.archive_missing_rollout()
        self.archived_raw.write_bytes(self.archived_raw.read_bytes()[:-4])
        with connection(self.archive_index) as c:
            c.execute('UPDATE sessions SET raw_archive_sha256=?,raw_archive_size_bytes=?', (
                hashlib.sha256(self.archived_raw.read_bytes()).hexdigest(), self.archived_raw.stat().st_size))
        created = []
        original = tempfile.TemporaryDirectory
        def temporary(*args, **kwargs):
            directory = original(*args, **kwargs)
            created.append(Path(directory.name))
            return directory
        with patch('ai.codex_archive_refs.tempfile.TemporaryDirectory', side_effect=temporary):
            with self.assertRaisesRegex(ValueError, 'malformed archived'):
                self.a.export('P1')
        self.assertTrue(created)
        self.assertTrue(all(not path.exists() for path in created))

    def test_verified_archive_and_prose_review_preserve_the_same_guards(self):
        text = 'Token: preparo un passaggio protetto.'
        self.events[4] = self.message('commentary', text)
        self.write()
        record = self.prose_review(text)
        self.archive_missing_rollout()
        with self.assertRaisesRegex(ValueError, 'credential-like'):
            self.a.export('P1')
        reader = LocalSource(self.home, self.archive_index, reviewed_prose=[record])
        reviewed = Analysis(self.r, reader)
        exported = reviewed.export('P1')
        self.assertEqual(exported['messages'][0]['text'], text)
        reviewed.commit('P1', {'source_sha256': exported['source_sha256'], 'findings': []})
        self.assertFalse(self.path.exists())

    def test_additive_backup_idempotence_and_safe_rollback(self):
        with connection(self.db) as c, connection(self.backup) as b:
            self.assertEqual(c.execute('SELECT * FROM prompt_id_registry').fetchall(), b.execute('SELECT * FROM prompt_id_registry').fetchall())
            self.assertEqual(len(b.execute('SELECT * FROM prompt_id_registry').fetchall()),347)
            self.assertNotIn('analizzato',[r[1] for r in b.execute('PRAGMA table_info(prompt_codex)')])
        self.assertIsNone(self.r.migrate()['backup'])
        # A failed additive migration leaves all DDL/data unchanged; backup is recoverable.
        failed = self.root/'failed.sqlite'
        with connection(self.backup) as b, connection(failed) as c: b.backup(c)
        with patch('ai.prompt_analysis.ensure_schema',side_effect=ValueError('injected failure')):
            with self.assertRaises(ValueError): Registry(failed).migrate()
        with connection(failed) as c:
            self.assertNotIn('analizzato',[r[1] for r in c.execute('PRAGMA table_info(prompt_codex)')])
            self.assertEqual(c.execute('SELECT count(*) FROM prompt_id_registry').fetchone()[0],347)
        # Code rollback uses original reader/schema and keeps committed identities.
        self.assertTrue(self.r.show('P1')['verification']['VALID'])

    def test_visible_export_and_real_completion_gate(self):
        exported = self.a.export('P1')
        self.assertEqual([m['phase'] for m in exported['messages']],['commentary','final_answer'])
        self.assertNotIn('PRIVATE_',json.dumps(exported))
        self.assertEqual(self.r.chat('11111111-1111-4111-8111-111111111111')['analizzato'],0)
        self.assertEqual(self.a.queue()['eligible'][0]['chat_id'],'11111111-1111-4111-8111-111111111111')
        self.assertEqual(self.a.queue()['skipped'],[])
        self.events.pop(); self.write()
        with self.assertRaisesRegex(ValueError,'not verifiably concluded'): self.a.export('P1')
        self.assertFalse(self.a.queue()['eligible'])

    def test_queue_uses_bounded_probe_and_exact_archive_digest(self):
        first = self.a.queue()
        self.assertEqual(first['summary']['full_transcript_exports'], 0)
        self.assertLessEqual(first['summary']['probe_bytes'], 256 * 1024)
        self.a.commit('P1', self.payload(0))
        with sqlite3.connect(self.archive_index) as c:
            c.execute('''CREATE TABLE sessions(
                session_id TEXT,source_path TEXT,source_sha256 TEXT,source_size_bytes INTEGER,
                status TEXT,last_timestamp_utc TEXT,updated_at_utc TEXT)''')
            raw = self.path.read_bytes()
            c.execute('INSERT INTO sessions VALUES(?,?,?,?,?,?,?)',(
                '11111111-1111-4111-8111-111111111111',str(self.path),
                hashlib.sha256(raw).hexdigest(),len(raw),'complete','now','now'))
        unchanged = self.a.queue()
        self.assertEqual(unchanged['summary']['full_transcript_exports'], 0)
        self.assertEqual(unchanged['summary']['unchanged_analyzed'], 1)
        self.events.append(self.event('item_completed', item={
            'type':'CommandExecution','aggregated_output':'private-only-change'}))
        self.write()
        same_public_version = self.a.queue()
        self.assertEqual(same_public_version['summary']['full_transcript_exports'], 1)
        self.assertEqual(same_public_version['summary']['already_analyzed_version'], 1)
        self.assertFalse(same_public_version['eligible'])

    def test_queue_skips_remote_source_and_visible_append_after_completion(self):
        remote = '22222222-2222-4222-8222-222222222222'
        self.r.update('P2', {'status':'launched','codex_deeplink':'codex://threads/' + remote})
        queued = self.a.queue()
        self.assertIn('thread absent from local Codex index', {
            item['chat_id']: item['reason'] for item in queued['skipped']
        }[remote])
        self.events.append(self.message('commentary', 'Late visible append.'))
        self.write()
        queued = self.a.queue()
        self.assertNotIn('11111111-1111-4111-8111-111111111111', {
            item['chat_id'] for item in queued['eligible']})
        self.assertIn('active, incomplete', {
            item['chat_id']: item['reason'] for item in queued['skipped']
        }['11111111-1111-4111-8111-111111111111'])

    def test_empty_final_never_qualifies_as_visible_completion(self):
        for text in ('', ' \n\t'):
            self.events[-2] = self.message('final_answer', text)
            self.write()
            with self.assertRaisesRegex(ValueError, 'not verifiably concluded'):
                self.a.export('P1')
            self.assertFalse(self.a.queue()['eligible'])
            with connection(self.db) as c:
                self.assertEqual(c.execute('SELECT analizzato FROM codex_chats').fetchone()[0], 0)

    def test_large_raw_archive_preserves_all_public_messages_and_privacy(self):
        original = self.a.export('P1')['messages']
        # Real raw size above the former 64 MiB limit, with small individual
        # ignored events. Tool canaries must never enter the public source.
        ignored = self.event('item_completed', item={
            'type': 'CommandExecution',
            'aggregated_output': 'password=PRIVATE_TOOL_CANARY' + 'x' * (1024 * 1024),
        })
        with self.path.open('w') as stream:
            for event in self.events[:-1]:
                stream.write(json.dumps(event) + '\n')
            for _ in range(65):
                stream.write(json.dumps(ignored) + '\n')
            stream.write(json.dumps(self.events[-1]) + '\n')
        self.assertGreater(self.path.stat().st_size, 64 * 1024 * 1024)
        exported = self.a.export('P1')
        self.assertEqual(exported['messages'], original)
        self.assertNotIn('PRIVATE_', json.dumps(exported))
        users = self.a.source.read_user_messages({'codex_deeplink': exported['codex_deeplink']})
        self.assertEqual(users['messages'], [])

    def test_large_compaction_preserves_public_source_and_privacy(self):
        original = self.a.export('P1')['messages']
        compacted = {'type': 'compacted', 'payload': {
            'additional_tools': 'password=PRIVATE_COMPACTION_CANARY' + 'x' * (9 * 1024 * 1024),
        }}
        self.events.insert(-1, compacted)
        self.write()
        exported = self.a.export('P1')
        self.assertEqual(exported['messages'], original)
        self.assertNotIn('PRIVATE_', json.dumps(exported))
        self.assertEqual(self.a.source.read_user_messages({
            'codex_deeplink': exported['codex_deeplink'],
        })['messages'], [])

        # A larger nonpublic event must still fail before JSON materialization.
        from ai.prompt_analysis import MAX_ROLLOUT_EVENT_BYTES
        compacted['payload']['additional_tools'] = 'x' * MAX_ROLLOUT_EVENT_BYTES
        self.write()
        with self.assertRaisesRegex(ValueError, 'bounded parsing budget'):
            self.a.export('P1')

    def test_rollout_parsing_budgets_fail_closed(self):
        from ai.prompt_analysis import bounded_rollout_lines, MAX_ROLLOUT_BYTES
        for setting in ('MAX_ROLLOUT_EVENT_BYTES', 'MAX_ROLLOUT_EVENTS', 'MAX_ROLLOUT_BYTES'):
            with self.subTest(setting=setting), patch('ai.prompt_analysis.' + setting, 1):
                with self.assertRaisesRegex(ValueError, 'bounded parsing budget'):
                    with bounded_rollout_lines(self.path) as lines:
                        list(lines)
        with self.path.open('wb') as stream:
            stream.truncate(MAX_ROLLOUT_BYTES + 1)
        with self.assertRaisesRegex(ValueError, 'bounded export size'):
            self.a.export('P1')
        with self.assertRaisesRegex(ValueError, 'bounded export size'):
            self.a.source.read_user_messages({'codex_deeplink': 'codex://threads/11111111-1111-4111-8111-111111111111'})

    def test_active_cancelled_unknown_legacy_and_incomplete_sources(self):
        for bad in ('123456','P01','P0','P999'):
            with self.assertRaises(ValueError): self.a.export(bad)
        self.r.update('P3',{'status':'cancelled'})
        self.assertNotIn('P3',[s['chat_id'] for s in self.a.queue()['skipped']])
        self.events.append(self.event('task_started',turn_id='turn-two')); self.write()
        with self.assertRaises(ValueError): self.a.export('P1')
        self.path.write_text('{broken\n')
        with self.assertRaisesRegex(ValueError,'malformed'): self.a.export('P1')
        self.path.unlink()
        self.assertFalse(self.a.queue()['eligible'])
        self.assertEqual(self.r.chat('11111111-1111-4111-8111-111111111111')['analizzato'],0)

    def test_zero_multiple_idempotent_and_no_conflicting_retry(self):
        p = self.payload(0)
        first = self.a.commit('P1',p); second = self.a.commit('P1',p)
        self.assertEqual(first['findings'],[]); self.assertTrue(second['idempotent'])
        self.assertEqual(first['analyzed_at'],second['analyzed_at'])
        self.assertFalse(self.a.queue()['eligible'])
        with self.assertRaisesRegex(ValueError,'conflict'): self.a.commit('P1',self.payload(1))
        self.events[4] = self.message('commentary','New source revision with technical evidence.'); self.write()
        many = self.a.commit('P1',self.payload(3))
        self.assertEqual(len(many['findings']),3)
        self.assertTrue(self.a.commit('P1',self.payload(3))['idempotent'])

    def test_findings_validation_constraints_and_link(self):
        for field, value in [('category','other'),('severity','other'),('evidence_ref','invented'),('description','')]:
            p = self.payload(); p['findings'][0][field] = value
            with self.subTest(field=field), self.assertRaises(ValueError): self.a.commit('P1',p)
        p = self.payload(); p['findings'].append(p['findings'][0])
        with self.assertRaises(ValueError): self.a.commit('P1',p)
        saved = self.a.commit('P1',self.payload(2)); fid=saved['findings'][0]['finding_id']
        self.a.link(fid,'P2'); self.a.link(fid,'P2')
        for target in ('P999','123456','P3'):
            with self.assertRaises(ValueError): self.a.link(fid,target)
        with connection(self.db) as c:
            c.execute('PRAGMA foreign_keys=ON')
            with self.assertRaises(sqlite3.IntegrityError): c.execute('UPDATE codex_chat_findings SET resolution_prompt_id=999 WHERE finding_id=?',(fid,))
            with self.assertRaises(sqlite3.IntegrityError): c.execute("UPDATE codex_chat_findings SET category='other' WHERE finding_id=?",(fid,))
            with self.assertRaises(sqlite3.IntegrityError): c.execute('UPDATE prompt_codex SET analizzato=2 WHERE id=2')
            with self.assertRaises(sqlite3.IntegrityError): c.execute('UPDATE prompt_codex SET analizzato=1 WHERE id=2')
        self.events[4] = self.message('commentary','Changed evidence in next revision.'); self.write()
        current = self.a.commit('P1',self.payload(1))
        self.assertEqual(current['findings'][0]['finding_id'],fid)
        self.assertEqual(current['findings'][0]['resolution_prompt_id'],2)
        self.assertEqual(current['findings'][1]['disposition'],'superseded')
        self.assertTrue(self.a.commit('P1',self.payload(1))['idempotent'])

    def test_backlog_groups_current_findings_without_changing_dispositions(self):
        saved = self.a.commit('P1', self.payload(2))
        self.a.link(saved['findings'][0]['finding_id'], 'P2')
        before = self.a.backlog()
        self.assertEqual(before['totals']['findings'], 2)
        self.assertEqual(before['totals']['by_severity'], {'medium': 2})
        self.assertEqual(before['totals']['by_category'], {'bottleneck': 2})
        self.assertEqual(before['totals']['resolution_links'], 1)
        self.assertEqual(before['chats'][0]['resolution_prompts'], [
            {'prompt_id': 'P2', 'status': 'registered'}])
        with connection(self.db) as c:
            self.assertEqual(c.execute(
                "SELECT count(*) FROM codex_chat_findings WHERE disposition='open'"
            ).fetchone()[0], 2)

    def test_changed_source_hash_and_concurrent_change_roll_back(self):
        old = self.payload()
        self.events[4] = self.message('commentary','Changed visible source'); self.write()
        with self.assertRaisesRegex(ValueError,'hash changed'): self.a.commit('P1',old)
        p = self.payload(); original = self.a.source.read; count=0
        def race(row):
            nonlocal count
            count+=1
            if count==2:
                self.events[4]=self.message('commentary','Changed during transaction'); self.write()
            return original(row)
        with patch.object(self.a.source,'read',side_effect=race):
            with self.assertRaisesRegex(ValueError,'changed during'): self.a.commit('P1',p)
        self.assertEqual(self.r.chat('11111111-1111-4111-8111-111111111111')['analizzato'],0)
        self.assertEqual(self.a.export('P1')['findings'],[])

    def test_privacy_fail_closed_and_identity(self):
        for text in ('password=SECRET_CANARY', 'Authorization: Bearer aaaaaaaaaaaaaa', 'https://{}@example.invalid'.format('user:password')):
            self.events[4]=self.message('commentary',text); self.write()
            with self.assertRaisesRegex(ValueError,'credential-like'): self.a.export('P1')
        self.events[4]=self.message('commentary','Safe message')
        self.events[0]['payload']['id']='other'; self.write()
        with self.assertRaisesRegex(ValueError,'identity mismatch'): self.a.export('P1')

    def test_declared_inherited_parent_metadata_is_bounded_to_preamble(self):
        child='11111111-1111-4111-8111-111111111111'
        parent='22222222-2222-4222-8222-222222222222'
        inherited={'type':'session_meta','payload':{'id':parent,'source':'vscode'}}
        self.events[0]['payload']['source']={'subagent':{'thread_spawn':{'parent_thread_id':parent}}}
        self.events.insert(1,inherited); self.write()
        self.assertEqual(self.a.export('P1')['chat_id'],child)
        self.assertEqual(self.a.source.read_user_messages({'codex_deeplink':'codex://threads/'+child})['chat_id'],child)

        self.events[0]['payload'].pop('source')
        self.write()
        with self.assertRaisesRegex(ValueError,'identity mismatch'): self.a.export('P1')

        self.events[0]['payload']['source']={'subagent':{'thread_spawn':{'parent_thread_id':parent}}}
        self.events.insert(2,self.events.pop(1)); self.write()
        with self.assertRaisesRegex(ValueError,'identity mismatch'): self.a.export('P1')

    def test_public_text_and_image_exports_only_bounded_provenance(self):
        data=b'\x89PNG\r\n\x1a\npublic-image'
        self.events.insert(2,self.image_message(data)); self.write()
        exported=self.a.export('P1'); user=exported['messages'][0]
        self.assertEqual(user['text'],'Text before image.\nText after image.')
        self.assertEqual(user['attachments'],[{
            'attachment_ref':'codex://threads/11111111-1111-4111-8111-111111111111#L3:part-2',
            'type':'input_image','media_type':'image/png','byte_length':len(data),
            'sha256':hashlib.sha256(data).hexdigest(),'detail':'high',
        }])
        encoded=json.dumps(exported)
        self.assertNotIn(base64.b64encode(data).decode(),encoded)
        self.assertNotIn('public-image',encoded)

    def test_public_image_unsupported_metadata_content_and_secret_refuse(self):
        bad_cases=[
            (self.image_message(caption='not exported'),'attachment metadata'),
            (self.image_message(detail='maximum'),'attachment detail'),
            (self.image_message(image_url='https://example.invalid/private.png'),'attachment encoding'),
            (self.image_message(data=b'not-a-png'),'attachment content'),
        ]
        for event,error in bad_cases:
            self.events.insert(2,event); self.write()
            with self.subTest(error=error), self.assertRaisesRegex(ValueError,error): self.a.export('P1')
            self.events.pop(2)
        secret=self.image_message(); secret['payload']['content'][0]['text']='password=SECRET_CANARY'
        self.events.insert(2,secret); self.write()
        with self.assertRaisesRegex(ValueError,'credential-like'): self.a.export('P1')

    def test_image_digest_revision_preserves_analysis_history_and_idempotence(self):
        self.events.insert(2,self.image_message()); self.write()
        first_payload=self.payload(); first=self.a.commit('P1',first_payload)
        self.assertTrue(self.a.commit('P1',first_payload)['idempotent'])
        first_finding=first['findings'][0]['finding_id']
        self.events[2]=self.image_message(b'\x89PNG\r\n\x1a\nchanged-image'); self.write()
        with self.assertRaisesRegex(ValueError,'hash changed'): self.a.commit('P1',first_payload)
        second_payload=self.payload(); second=self.a.commit('P1',second_payload)
        self.assertEqual(second['findings'][0]['finding_id'],first_finding)
        self.assertTrue(self.a.commit('P1',second_payload)['idempotent'])
        with connection(self.db) as c:
            self.assertEqual(c.execute('SELECT count(*) FROM codex_chat_analysis_history').fetchone()[0],2)

    def test_explicit_channel_fallback_never_analysis_or_ambiguous_channel(self):
        self.events=[self.events[0], self.events[1],
            {'type':'response_item','payload':{'type':'message','role':'assistant','channel':'analysis','content':[{'type':'output_text','text':'PRIVATE_REASONING_CANARY'}]}},
            {'type':'response_item','payload':{'type':'message','role':'assistant','content':[{'type':'output_text','text':'AMBIGUOUS_CANARY'}]}},
            {'type':'response_item','payload':{'type':'message','role':'assistant','channel':'final','content':[{'type':'output_text','text':'P1 — PASS — Test'}]}}, self.events[-1]]
        self.write(); exported=self.a.export('P1')
        self.assertEqual(len(exported['messages']),1)
        self.assertNotIn('CANARY',json.dumps(exported))

    def test_concurrent_commits_are_idempotent(self):
        import concurrent.futures
        p=self.payload(2)
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
            receipts=list(pool.map(lambda _:self.a.commit('P1',p),range(4)))
        self.assertEqual(sum(not r['idempotent'] for r in receipts),1)
        self.assertEqual(len(self.a.export('P1')['findings']),2)

    def test_snapshot_guard_retains_analyses_and_resolution_associations(self):
        from types import SimpleNamespace
        from tests.test_megavault_update import updater
        saved=self.a.commit('P1',self.payload())
        fid=saved['findings'][0]['finding_id']; self.a.link(fid,'P2')
        # guard_prompt_snapshot uses the conventional database basename.
        repo=self.root/'repo'; repo.mkdir()
        incoming=self.root/'incoming.sqlite'
        with connection(self.db) as c, connection(repo/'megavault.sqlite') as live, connection(incoming) as other:
            c.backup(live); c.backup(other)
        def guard():
            with patch.object(updater.subprocess,'run',return_value=SimpleNamespace(stdout=incoming.read_bytes())):
                updater.guard_prompt_snapshot(repo)
        guard()
        with connection(incoming) as c:
            c.execute('UPDATE codex_chat_findings SET resolution_prompt_id=NULL WHERE finding_id=?',(fid,))
        with self.assertRaisesRegex(updater.UpdateBlocked,'recorded_finding'): guard()
        with connection(incoming) as c:
            c.execute('UPDATE codex_chat_findings SET resolution_prompt_id=2 WHERE finding_id=?',(fid,))
            c.execute("UPDATE codex_chats SET analizzato=0,analyzed_at=NULL,analysis_source_sha256=NULL WHERE chat_id=?", ('11111111-1111-4111-8111-111111111111',))
        with self.assertRaisesRegex(updater.UpdateBlocked,'regresses_analysis'): guard()
        with connection(incoming) as c:
            c.execute("UPDATE codex_chats SET analizzato=1,analyzed_at='2999-01-01',analysis_source_sha256=?,updated_at='2999-01-01' WHERE chat_id=?",('b'*64,'11111111-1111-4111-8111-111111111111'))
            c.execute("UPDATE codex_chat_findings SET description='New observed revision',updated_at='2999-01-01' WHERE finding_id=?",(fid,))
        guard()

    def test_cli_entrypoints(self):
        from contextlib import redirect_stdout
        import io
        def cli(args):
            output=io.StringIO()
            with patch.dict('os.environ',{'CODEX_HOME':str(self.home)}), redirect_stdout(output):
                code=dispatch(['prompt',*args], self.db)
            self.assertEqual(code,0,output.getvalue())
            return json.loads(output.getvalue())
        export=cli(['analysis-export','P1']); self.assertEqual(export['chat_id'],'11111111-1111-4111-8111-111111111111')
        self.assertEqual(cli(['analysis-queue'])['eligible'][0]['chat_id'],'11111111-1111-4111-8111-111111111111')
        self.assertEqual(cli(['analysis-backlog'])['totals']['findings'],0)
        file=self.root/'findings.json'; file.write_text(json.dumps(self.payload()))
        saved=cli(['analysis-commit','P1','--findings-file',str(file)])
        linked=cli(['finding-resolution',str(saved['findings'][0]['finding_id']),'--resolution-prompt-id','P2'])
        self.assertEqual(linked['resolution_prompt_id'],2)
