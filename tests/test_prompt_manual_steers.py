import concurrent.futures
import hashlib
import io
import json
import sqlite3
import unittest
from contextlib import redirect_stdout
from unittest.mock import patch

from ai.prompt_codex import dispatch
from ai.prompt_manual_steers import ManualSteers
from ai.prompt_analysis import connection
from tests import test_prompt_analysis as fixture


CID = '11111111-1111-4111-8111-111111111111'


class ManualSteerTests(unittest.TestCase):
    setUp = fixture.AnalysisTests.setUp
    event = fixture.AnalysisTests.event
    message = fixture.AnalysisTests.message
    write = fixture.AnalysisTests.write

    def user(self, text, second):
        return {
            'timestamp': f'2026-10-12T09:00:{second:02d}Z',
            'type': 'response_item',
            'payload': {
                'type': 'message', 'role': 'user',
                'content': [{'type': 'input_text', 'text': text}],
            },
        }

    def steers(self):
        return ManualSteers(self.r, self.a.source)

    def test_active_chat_exact_numbered_steers_and_lookup(self):
        texts = [
            '1 - prima istruzione\nSeconda riga esatta.',
            '2 - seconda istruzione',
            '3 - terza istruzione',
            '4 - quarta istruzione\nContesto preservato.',
        ]
        self.events.extend([
            {'timestamp': '2026-10-12T09:00:05Z', 'type': 'response_item',
             'payload': {'type': 'message', 'role': 'assistant', 'channel': 'final',
                         'content': [{'type': 'output_text', 'text': '9 - esempio assistente'}]}},
            self.user('Esempio citato:\n8 - non è uno steer', 6),
            *[self.user(text, 10 + index) for index, text in enumerate(texts)],
            self.event('task_started', turn_id='active-turn'),
        ])
        self.write()
        before_prompts = self.r.path.stat().st_size
        first = self.steers().refresh(CID)
        self.assertEqual((first['matched'], first['inserted'], first['issues']), (4, 4, []))
        self.assertFalse(first['idempotent'])
        fourth = self.steers().show(CID, 4)
        self.assertEqual(fourth['manual_steer_id'], CID + '.4')
        self.assertEqual(fourth['text'], texts[3])
        self.assertEqual(fourth['text_sha256'], hashlib.sha256(texts[3].encode()).hexdigest())
        self.assertEqual(fourth['message_timestamp'], '2026-10-12T09:00:13Z')
        self.assertEqual(fourth['observation_status'] if 'observation_status' in fourth else 'canonical', 'canonical')
        self.assertEqual(fourth['history'][0]['observation_status'], 'canonical')
        self.assertEqual(self.r.chat(CID)['manual_steer_count'], 4)
        self.assertEqual(self.r.chat(CID)['analizzato'], 0)
        self.assertGreaterEqual(self.r.path.stat().st_size, before_prompts)
        retry = self.steers().refresh(CID)
        self.assertTrue(retry['idempotent'])
        self.assertEqual((retry['inserted'], retry['history_inserted']), (0, 0))
        with connection(self.db) as c:
            self.assertEqual(c.execute('SELECT count(*) FROM prompt_codex').fetchone()[0], 3)

    def test_duplicate_conflict_gap_and_order_are_non_destructive(self):
        self.events.extend([
            self.user('1 - canonical', 10),
            self.user('1 - canonical', 11),
            self.user('1 - conflicting text', 12),
            self.user('4 - fourth', 13),
            self.user('3 - late third', 14),
        ])
        self.write()
        receipt = self.steers().refresh(CID)
        self.assertEqual({issue['kind'] for issue in receipt['issues']},
                         {'duplicate', 'conflict', 'gap', 'out_of_order'})
        saved = self.steers().show(CID, 1)
        self.assertEqual(saved['text'], '1 - canonical')
        self.assertEqual([row['observation_status'] for row in saved['history']],
                         ['canonical', 'duplicate', 'conflict'])
        with connection(self.db) as c:
            c.execute('PRAGMA foreign_keys=ON')
            with self.assertRaises(sqlite3.IntegrityError):
                c.execute("UPDATE codex_manual_steers SET text='changed' WHERE chat_id=? AND steer_number=1", (CID,))
            with self.assertRaises(sqlite3.IntegrityError):
                c.execute('DELETE FROM codex_manual_steer_history WHERE chat_id=?', (CID,))

    def test_missing_timestamp_fails_closed_without_partial_rows(self):
        event = self.user('1 - timestamp richiesto', 10)
        event.pop('timestamp')
        self.events.append(event)
        self.write()
        with self.assertRaisesRegex(ValueError, 'timestamp unavailable'):
            self.steers().refresh(CID)
        with connection(self.db) as c:
            self.assertEqual(c.execute('SELECT count(*) FROM codex_manual_steers').fetchone()[0], 0)

    def test_additive_steer_schema_does_not_touch_prompt_timestamps(self):
        before = self.r.show('P1')['updated_at']
        with connection(self.db) as c:
            c.execute('DROP TABLE codex_manual_steer_history')
            c.execute('DROP TABLE codex_manual_steers')
        receipt = self.r.migrate()
        self.assertTrue(receipt['backup'])
        self.assertEqual(self.r.show('P1')['updated_at'], before)
        self.assertIsNone(self.r.migrate()['backup'])

    def test_concurrent_refresh_is_idempotent(self):
        self.events.append(self.user('1 - una sola registrazione', 10))
        self.write()
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
            receipts = list(pool.map(lambda _: self.steers().refresh(CID), range(4)))
        self.assertEqual(sum(receipt['inserted'] for receipt in receipts), 1)
        with connection(self.db) as c:
            self.assertEqual(c.execute('SELECT count(*) FROM codex_manual_steers').fetchone()[0], 1)
            self.assertEqual(c.execute('SELECT count(*) FROM codex_manual_steer_history').fetchone()[0], 1)

    def test_source_change_rolls_back_and_cli_round_trip(self):
        self.events.append(self.user('1 - stabile', 10))
        self.write()
        manual = self.steers()
        original = manual.source.read_user_messages
        calls = 0

        def race(row):
            nonlocal calls
            calls += 1
            result = original(row)
            if calls == 2:
                changed = dict(result)
                changed['source_sha256'] = 'f' * 64
                return changed
            return result

        with patch.object(manual.source, 'read_user_messages', side_effect=race):
            with self.assertRaisesRegex(ValueError, 'source changed'):
                manual.refresh(CID)
        with connection(self.db) as c:
            self.assertEqual(c.execute('SELECT count(*) FROM codex_manual_steers').fetchone()[0], 0)

        def cli(args):
            output = io.StringIO()
            with patch.dict('os.environ', {'CODEX_HOME': str(self.home)}), redirect_stdout(output):
                self.assertEqual(dispatch(['prompt', *args], self.db), 0, output.getvalue())
            return json.loads(output.getvalue())

        refreshed = cli(['steer-refresh', CID])
        self.assertEqual(refreshed['inserted'], 1)
        shown = cli(['steer-show', CID, '1'])
        self.assertEqual(shown['text'], '1 - stabile')


if __name__ == '__main__':
    unittest.main()
