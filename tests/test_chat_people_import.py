from contextlib import closing
import json
from pathlib import Path
import tempfile
import unittest

from ai import chat_people as cp
from ai.chat_people_import import sms_xml, telegram_json


class ImportTests(unittest.TestCase):
    def test_telegram_native_ids_entities_and_groups(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/'fixture.json'
            row={'type':'personal_chat','id':42,'name':'Synthetic','messages':[
                {'id':1,'date_unixtime':'1767225600','text':['hello ',{'type':'bold','text':'world'}],'from':'Fixture'}]}
            path.write_text(json.dumps({'chats':{'list':[row,dict(row,type='private_group')]}}))
            chats=list(telegram_json(path,'fixture-account'))
            self.assertEqual(1,len(chats))
            self.assertEqual('hello world',chats[0]['messages'][0]['text'])
            with closing(cp.connect(Path(tmp)/'people')) as db, db:
                cp.ingest(db,chats);cp.ingest(db,chats)
                self.assertEqual(1,db.execute('SELECT count(*) FROM messages').fetchone()[0])
            row['messages']*=2
            path.write_text(json.dumps(row))
            with self.assertRaisesRegex(ValueError,'duplicate'):
                list(telegram_json(path,'fixture-account'))

    def test_sms_duplicates_updates_and_xml_safety(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/'fixture.xml'
            sms='<sms address="+12025550123" date="1767225600000" type="1" body="fixture" contact_name="Synthetic" />'
            path.write_text('<smses>'+sms*2+'</smses>')
            chats=list(sms_xml(path,'fixture-sim'))
            self.assertEqual(2,len(chats[0]['messages']))
            self.assertNotEqual(*[r['id'] for r in chats[0]['messages']])
            with closing(cp.connect(Path(tmp)/'people')) as db, db:
                cp.ingest(db,chats);cp.ingest(db,chats)
                self.assertEqual(2,db.execute('SELECT count(*) FROM messages').fetchone()[0])
            for text in ['<!DOCTYPE smses [<!ENTITY x "bad">]><smses/>','<smses><mms/></smses>']:
                path.write_text(text)
                with self.assertRaises(ValueError):
                    sms_xml(path,'fixture-sim')


if __name__=='__main__':
    unittest.main()
