from contextlib import closing
from datetime import datetime,timezone
from pathlib import Path
import tempfile
from types import SimpleNamespace as NS
import unittest
from unittest.mock import patch

from ai import chat_people as cp
from ai.chat_collect import collect_telegram
from ai.chat_phone import normalize


class CollectionTests(unittest.TestCase):
    def test_phone_unicode_multiline_native_ids_groups_and_drafts(self):
        snapshot={'sms':[dict(_id='1',address='+12025550123',date='1767225600000',type='1',body='one\nbody=two 😃'),
                         dict(_id='2',address='+12025550123',date='1767225600000',type='3',body='unsent')],
                  'mms':[dict(_id='1',date='1767225600',msg_box='2',sub='',
                              addresses=[dict(address='+12025550123',type='151')],
                              parts=[dict(_id='10',ct='text/plain',text='MMS text'),dict(_id='11',ct='image/jpeg',text=None)]),
                         dict(_id='2',date='1767225600',msg_box='2',sub='',
                              addresses=[dict(address='+12025550123',type='151'),dict(address='+12025550124',type='151')],parts=[])]}
        chats=normalize(snapshot,'synthetic-device')
        self.assertEqual(2,len(chats))
        self.assertEqual(['sms:1','mms:1'],[m['id'] for m in chats[0]['messages']])
        self.assertIn('😃',chats[0]['messages'][0]['text'])
        self.assertEqual('11',chats[0]['messages'][1]['media'][0]['part_id'])
        self.assertTrue(chats[1]['external'].startswith('group:'))

    def test_telegram_discovers_without_linking_and_fetches_only_selected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)/'people';session=Path(tmp)/'session';session.touch()
            calls=[]
            entity=NS(id=42,bot=False,is_self=False,first_name='Synthetic')
            message=NS(id=10,date=datetime(2026,1,1,tzinfo=timezone.utc),out=False,message='fixture',media=None)
            class Client:
                def __init__(self,*args,**kwargs):
                    self.assertions=kwargs
                    if kwargs['receive_updates'] is not False:raise AssertionError('updates must stay disabled')
                def connect(self):pass
                def disconnect(self):pass
                def is_user_authorized(self):return True
                def get_me(self):return NS(id=7)
                def iter_dialogs(self,**kwargs):return [NS(entity=entity,is_user=True,name='Synthetic'),NS(entity=NS(id=99,bot=True,is_self=False),is_user=True,name='Bot')]
                def get_entity(self,peer):return entity
                def iter_messages(self,*args,**kwargs):calls.append(kwargs);return [message]
            with patch.dict('os.environ',{'TELEGRAM_API_ID':'1','TELEGRAM_API_HASH':'synthetic'}),patch('pathlib.Path.home',return_value=Path(tmp)):
                first=collect_telegram(root,client_factory=Client,session_path=session)
                self.assertEqual(1,first['discovered']);self.assertEqual(0,first['selected']);self.assertEqual([],calls)
                data=cp.overview(root)
                self.assertEqual([],data['people'])
                chat=data['chats'][0]
                cp.assign({'chats':[{'id':chat['id'],'revision':0}],'name':'Owner choice'},'synthetic-owner',root)
                second=collect_telegram(root,client_factory=Client,session_path=session)
                third=collect_telegram(root,client_factory=Client,session_path=session)
                self.assertEqual(1,second['selected'])
                self.assertEqual(10,calls[2]['min_id'])
                with closing(cp.connect(root)) as db:
                    self.assertEqual(1,db.execute('SELECT count(*) FROM messages').fetchone()[0])
                    self.assertEqual(1,db.execute('SELECT count(*) FROM message_revisions').fetchone()[0])


if __name__=='__main__':unittest.main()
