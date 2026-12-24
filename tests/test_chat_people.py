from contextlib import closing
import hashlib
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest

from ai import chat_people as cp
from ai.telegram_command_webapp import WebAppError


def chat(platform='whatsapp', account='fixture', external='one', label='Sample contact'):
    return dict(platform=platform, account=account, external=external, label=label, coverage='partial',
                messages=[dict(id='one', at='2026-01-01T12:00:00.000+00:00', sender='test', text='<b>fixture</b>', kind='text')])


class PeopleTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)/'people'
        with closing(cp.connect(self.root)) as db, db:
            cp.ingest(db, [chat(), chat('telegram'), chat('profile_chat')])

    def choices(self):
        return [{'id': c['id'], 'revision': c['revision']} for c in cp.overview(self.root)['chats']]

    def test_no_matching_by_name_platform_or_account(self):
        self.assertEqual([], cp.overview(self.root)['people'])
        self.assertTrue(all(c['person_id'] is None for c in cp.overview(self.root)['chats']))
        with closing(cp.connect(self.root)) as db, db:
            cp.ingest(db, [chat(account='second-account')])
        self.assertEqual(4, len(cp.overview(self.root)['chats']))

    def test_batch_owner_choice_preserved_by_idempotent_refresh_and_rename(self):
        result = cp.assign({'chats': self.choices(), 'name': 'Sample contact'}, 'fixture-owner', self.root)
        with closing(cp.connect(self.root)) as db, db:
            cp.ingest(db, [chat(label='New display name')])
            cp.ingest(db, [chat(label='New display name')])
        data = cp.overview(self.root)
        self.assertEqual({result['person_id']}, {c['person_id'] for c in data['chats']})
        self.assertEqual(3, len(cp.timeline(result['person_id'], root=self.root)['messages']))
        self.assertEqual('Sample contact', data['people'][0]['name'])

    def test_stale_batch_rolls_back_without_orphan_person_or_partial_move(self):
        original = self.choices()
        cp.assign({'chats': original[:1], 'name': 'First'}, 'owner', self.root)
        with self.assertRaises(WebAppError) as exc:
            cp.assign({'chats': original, 'name': 'Second'}, 'owner', self.root)
        self.assertEqual(409, exc.exception.status)
        self.assertEqual(1, len(cp.overview(self.root)['people']))
        self.assertEqual(1, sum(c['person_id'] is not None for c in cp.overview(self.root)['chats']))

    def test_detach_reassign_and_audit_preserve_messages(self):
        first = cp.assign({'chats': self.choices(), 'name': 'A'}, 'owner', self.root)['person_id']
        cp.assign({'chats': self.choices()[:1], 'detach': True}, 'owner', self.root)
        cp.assign({'chats': self.choices()[:1], 'person_id': first}, 'owner', self.root)
        self.assertEqual(3, len(cp.timeline(first, root=self.root)['messages']))
        with closing(cp.connect(self.root)) as db:
            self.assertEqual(5, db.execute('SELECT count(*) FROM edits').fetchone()[0])
            self.assertEqual([], db.execute('PRAGMA foreign_key_check').fetchall())
            self.assertEqual('ok', db.execute('PRAGMA quick_check').fetchone()[0])
        self.assertEqual(0o700, self.root.stat().st_mode & 0o777)
        self.assertEqual(0o600, (self.root/'people.sqlite3').stat().st_mode & 0o777)

    def test_invalid_payloads(self):
        for payload in [dict(chats=[]), dict(chats=self.choices(),name=[]),
                        dict(chats=self.choices(),name=' '),dict(chats=self.choices(),person_id=[]),
                        dict(chats=self.choices()*2,name='A')]:
            with self.assertRaises(WebAppError):
                cp.assign(payload, 'owner', self.root)

    def test_missing_sources_preserve_data_and_links(self):
        cp.assign({'chats': self.choices(), 'name': 'A'}, 'owner', self.root)
        before = cp.overview(self.root)['chats']
        result = cp.refresh(self.root, wa=Path(self.tmp.name)/'missing-wa', gr=Path(self.tmp.name)/'missing-gr', tg=Path(self.tmp.name)/'missing-tg')
        self.assertTrue(all(r['status']=='unavailable' for r in result.values()))
        self.assertEqual(before, cp.overview(self.root)['chats'])

    def test_timestamp_units_and_unknown_timezone(self):
        self.assertEqual('2026-01-01T00:00:00.000+00:00', cp.timestamp(1767225600000, milliseconds=True))
        self.assertEqual('2026-01-01T00:00:00.000+00:00', cp.timestamp('2026-01-01T01:00:00+01:00'))
        self.assertIsNone(cp.timestamp('2026-01-01T01:00:00'))
        self.assertIsNone(cp.timestamp(float('nan')))
        self.assertEqual('2026-01-01T00:00:00.000+00:00', cp.timestamp('2026-01-01T01:00:00', local_zone='Europe/Copenhagen'))
        self.assertIsNone(cp.timestamp('2026-10-25T02:30:00', local_zone='Europe/Copenhagen'))
        self.assertEqual('2026-01-01', cp.timestamp('2026-01-01'))

    def test_source_read_only_does_not_create_missing_database(self):
        missing = Path(self.tmp.name)/'absent.sqlite'
        with self.assertRaises(sqlite3.Error):
            cp.source_db(missing)
        self.assertFalse(missing.exists())

    def test_profile_chat_integrity_and_cross_conversation_validation(self):
        path=Path(self.tmp.name)/'gr.sqlite'
        with sqlite3.connect(path) as db:
            db.executescript('''CREATE TABLE chat_conversations(account_id,conversation_id,profile_id,status);
            CREATE TABLE profile_aliases(profile_id,alias);
            CREATE TABLE profile_snapshots(profile_id,snapshot_json,observed_ms);
            CREATE TABLE chat_native_messages(account_id,conversation_id,native_id,native_timestamp,payload_json,payload_sha256);
            INSERT INTO chat_conversations VALUES('10','10:20','20','partial');''')
            body=json.dumps({'nativeConversationId':'10:99','text':'fixture'})
            db.execute('INSERT INTO chat_native_messages VALUES(?,?,?,?,?,?)', ('10','10:20','1',1767225600000,body,hashlib.sha256(body.encode()).hexdigest()))
        with self.assertRaisesRegex(ValueError,'identity'):
            list(cp.profile_chat(path))
        with sqlite3.connect(path) as db:
            db.execute("UPDATE chat_native_messages SET payload_sha256='wrong'")
        with self.assertRaisesRegex(ValueError,'integrity'):
            list(cp.profile_chat(path))

    def test_pagination_and_no_messages_from_unassigned_chats(self):
        person=cp.assign({'chats': self.choices()[:1], 'name': 'A'}, 'owner', self.root)['person_id']
        cid=self.choices()[0]['id']
        with closing(cp.connect(self.root)) as db, db:
            db.executemany('INSERT INTO messages VALUES(?,?,?,?,?,?,?)',
                           [(cid,str(i),None,'test',str(i),'text','[]') for i in range(110)])
        first=cp.timeline(person,root=self.root)
        second=cp.timeline(person,first['next_offset'],self.root)
        self.assertEqual(100,len(first['messages']))
        self.assertEqual(11,len(second['messages']))
        self.assertIsNone(second['next_offset'])


if __name__ == '__main__':
    unittest.main()
