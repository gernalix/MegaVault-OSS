import hashlib
import json
import unittest
from unittest.mock import patch
from tests import test_prompt_analysis as analysis_fixture
from ai.prompt_codex import Registry, SCHEMA
from ai.prompt_analysis import ensure_schema, connection
from ai.prompt_transport import cycle

CID='11111111-1111-4111-8111-111111111111'
OTHER='22222222-2222-4222-8222-222222222222'

class ChatTests(unittest.TestCase):
    setUp=analysis_fixture.AnalysisTests.setUp
    event=analysis_fixture.AnalysisTests.event
    message=analysis_fixture.AnalysisTests.message
    write=analysis_fixture.AnalysisTests.write
    payload=analysis_fixture.AnalysisTests.payload
    def create(self,key,**fields):
        return self.r.create(dict(request_key=key,project_id=23,title='Steer',human_description='Esegue il lavoro descritto nel prompt di questa verifica.',prompt_body='exact instructions',is_goal=False,model='gpt-6',reasoning='medium',megavault_mode='STRICT',origin='codex',**fields))

    def test_four_prompts_binding_and_two_chats(self):
        self.create('steer1',prompt_kind='steer',parent_prompt_id='P1')
        self.create('steer2',prompt_kind='steer',parent_prompt_id='P4')
        self.create('independent',prompt_kind='initial')
        for pid in ('P4','P5','P6'):
            first=self.r.bind(pid,CID); again=self.r.bind(pid,'codex://threads/'+CID.upper())
            self.assertEqual(first['updated_at'],again['updated_at'])
        self.assertEqual(self.r.chat(CID)['prompt_ids'],['P1','P4','P5','P6'])
        self.assertEqual(self.a.export('P4')['source_sha256'],self.a.export('P1')['source_sha256'])
        self.r.bind('P4',OTHER)
        self.assertEqual(self.r.show('P4')['chat_ids'],[CID,OTHER])
        self.assertIsNone(self.r.show('P4')['codex_deeplink'])
        with self.assertRaisesRegex(ValueError,'exactly one chat'): self.a.export('P4')
        self.assertEqual(self.a.queue()['eligible'][0]['chat_id'],CID)
        self.assertEqual(self.a.queue()['skipped'][0]['chat_id'],OTHER)
        self.assertNotEqual(self.r.chat(CID)['chat_id'],self.r.chat(OTHER)['chat_id'])

    def test_parent_project_cycles_and_atomic_update(self):
        for parent in (None,'P999','P0'):
            with self.assertRaises(ValueError): self.create('bad',prompt_kind='steer',parent_prompt_id=parent)
        with connection(self.db) as c: c.execute('INSERT INTO projects VALUES(24)')
        data=dict(request_key='foreign',project_id=24,title='Test',human_description='Esegue il lavoro descritto nel prompt di questa verifica.',prompt_body='body',is_goal=False,model='gpt-6',reasoning='medium',megavault_mode='STRICT',origin='codex')
        self.r.create(data)
        with self.assertRaisesRegex(ValueError,'project'): self.create('bad-project',prompt_kind='steer',parent_prompt_id='P4')
        self.create('valid',prompt_kind='steer',parent_prompt_id='P1')
        with self.assertRaisesRegex(ValueError,'cycle'): self.r.update('P1',{'parent_prompt_id':'P5'})
        with self.assertRaises(ValueError): self.r.update('P1',{'codex_deeplink':'codex://threads/'+OTHER,'chatgpt_source_url':'bad'})
        self.assertEqual(self.r.show('P1')['chat_ids'],[CID])
        with connection(self.db) as c:
            with self.assertRaises(Exception): c.execute("UPDATE prompt_codex SET prompt_kind='initial' WHERE id=5")

    def test_full_conversation_new_version_and_history(self):
        first=self.a.commit(CID,self.payload())
        self.events.extend([
            self.event('task_started',turn_id='turn-two'),
            {'type':'response_item','payload':{'type':'message','role':'user','content':[{'type':'input_text','text':'P4 change the operative instructions'}]}},
            {'type':'response_item','payload':{'type':'message','role':'assistant','channel':'final','content':[{'type':'output_text','text':'P4 — PASS — Steer'}]}},
            self.event('task_complete',turn_id='turn-two')])
        self.write()
        self.assertEqual(len(self.a.queue()['eligible']),1)
        exported=self.a.export(CID)
        self.assertEqual([m['phase'] for m in exported['messages']],['commentary','final_answer','user','final_answer'])
        self.assertNotEqual(exported['source_sha256'],first['source_sha256'])
        p=self.payload(); second=self.a.commit(CID,p)
        self.assertEqual(second['findings'][0]['finding_id'],first['findings'][0]['finding_id'])
        self.assertTrue(self.a.commit('P1',p)['idempotent'])
        with connection(self.db) as c:
            self.assertEqual(c.execute('SELECT count(*) FROM codex_chat_analysis_history').fetchone()[0],2)
        self.events.append(self.event('user_message',message='new pending steer')); self.write()
        with self.assertRaises(ValueError): self.a.export(CID)

    def test_telegram_codex_origin_and_binding_readback(self):
        created=self.create('local-steer',prompt_kind='steer',parent_prompt_id='P1')
        self.assertNotIn('chatgpt_source_url',[f['field_name'] for f in created['verification']['PENDING']])
        events=[{'event_key':'bind','payload':json.dumps({'user_id':7,'chat_id':7,'command':'launch','prompt_id':'P4','codex_deeplink':'codex://threads/'+CID})}]
        sent=[]
        def rpc(data):
            if data['action']=='events': return events[:]
            sent.append(data)
            if data['action']=='ack': events.clear(); return {'ack':True}
            return {'published':True,'message_id':21}
        cycle(self.r,'7',rpc,self.root/'state.json')
        self.assertTrue(self.r.show('P4')['verification']['COMPLETE'])
        card=next(d['snapshot'] for d in sent if d['action']=='publish' and d['snapshot']['prompt_id']=='P4')
        self.assertEqual(card['chat_ids'],[CID]); self.assertEqual(card['verification']['PENDING'],[])
        self.assertNotIn('prompt_body',card)

    def test_migration_preserves_legacy_links_findings_and_ids(self):
        db=self.root/'legacy.sqlite'
        with connection(db) as c:
            c.row_factory=__import__('sqlite3').Row
            c.executescript('CREATE TABLE projects(project_id INTEGER PRIMARY KEY); INSERT INTO projects VALUES(23);'+SCHEMA)
            ensure_schema(c)
            for pid in (1,2,3):
                c.execute('''INSERT INTO prompt_codex(id,request_key,project_id,title,prompt_body,registration_sha256,prompt_sha256,is_goal,model,reasoning,megavault_mode,codex_deeplink,reserved_at,updated_at)
                  VALUES(?,?,23,'old','body',?,?,0,'model','medium','STRICT',?,'old','old')''',(pid,'old-'+str(pid),'a'*64,hashlib.sha256(b'body').hexdigest(),'codex://threads/'+CID if pid<3 else 'codex://threads/ambiguous'))
            c.execute("INSERT INTO prompt_codex_findings(source_prompt_id,finding_key,category,severity,description,recommended_action,evidence_ref,source_sha256,resolution_prompt_id,created_at,updated_at) VALUES(1,'old-key','bottleneck','low','issue','fix',? ,?,2,'old','old')",('codex://threads/'+CID+'#L5','b'*64))
            c.execute("UPDATE prompt_codex SET analizzato=1,analyzed_at='old',analysis_source_sha256=? WHERE id=1",('b'*64,))
            before=[tuple(r) for r in c.execute('SELECT * FROM prompt_codex_findings')]
        r=Registry(db); receipt=r.migrate()
        self.assertTrue(receipt['backup']); self.assertEqual(receipt['warnings'][0]['prompt_id'],'P3')
        self.assertNotEqual(r.show('P1')['updated_at'],'old')
        self.assertEqual(r.chat(CID)['prompt_ids'],['P1','P2']); self.assertEqual(r.chat(CID)['analizzato'],0)
        self.assertIsNone(r.chat(CID)['analysis_source_sha256'])
        with connection(db) as c:
            self.assertEqual(c.execute('SELECT * FROM prompt_codex_findings').fetchall(),before)
            self.assertEqual(c.execute('SELECT finding_id,resolution_prompt_id FROM codex_chat_findings').fetchone(),(1,2))
            self.assertEqual(c.execute('PRAGMA integrity_check').fetchone()[0],'ok'); self.assertFalse(c.execute('PRAGMA foreign_key_check').fetchall())
        self.assertIsNone(r.migrate()['backup'])

    def test_reintroduced_finding_retains_disposition_and_resolution(self):
        first=self.a.commit(CID,self.payload()); fid=first['findings'][0]['finding_id']
        self.a.link(fid,'P2')
        with connection(self.db) as c:
            c.execute("UPDATE codex_chat_findings SET disposition='resolved' WHERE finding_id=?",(fid,))
        self.events[4]=self.message('commentary','Second version'); self.write()
        self.a.commit(CID,self.payload(0))
        self.events[4]=self.message('commentary','Third version'); self.write()
        current=self.a.commit(CID,self.payload())['findings'][0]
        self.assertEqual((current['finding_id'],current['resolution_prompt_id'],current['disposition']),(fid,2,'resolved'))

    def test_distinct_chats_have_independent_hash_and_findings(self):
        self.r.bind('P2',OTHER)
        path=self.home/'second.jsonl'
        events=json.loads(json.dumps(self.events).replace(CID,OTHER))
        path.write_text(''.join(json.dumps(e)+'\n' for e in events))
        with connection(self.home/'state_5.sqlite') as c: c.execute('INSERT INTO threads VALUES(?,?)',(OTHER,str(path)))
        one=self.a.export(CID); two=self.a.export(OTHER)
        self.assertNotEqual(one['source_sha256'],two['source_sha256'])
        payload={'source_sha256':two['source_sha256'],'findings':[{**self.payload()['findings'][0],'evidence_ref':two['messages'][0]['ref']}]}
        self.a.commit(CID,self.payload()); second=self.a.commit(OTHER,payload)
        self.assertNotEqual(self.a.export(CID)['findings'][0]['finding_id'],second['findings'][0]['finding_id'])
        self.assertFalse(self.a.queue()['eligible'])

    def test_mixed_channels_in_same_turn_retain_every_distinct_message(self):
        fallback={'type':'response_item','payload':{'type':'message','role':'assistant','channel':'commentary','content':[{'type':'output_text','text':'Additional public progress'}]}}
        duplicate={'type':'response_item','payload':{'type':'message','role':'assistant','channel':'final','content':[{'type':'output_text','text':self.events[5]['payload']['item']['content'][0]['text']}]}}
        self.events.insert(5,fallback); self.events.insert(7,duplicate); self.write()
        exported=self.a.export(CID)
        self.assertEqual([m['phase'] for m in exported['messages']],['commentary','commentary','final_answer'])
        self.assertIn('Additional public progress',[m['text'] for m in exported['messages']])
        self.events.append([]); self.write()
        self.assertFalse(self.a.queue()['eligible'])
        self.assertIn('malformed',self.a.queue()['skipped'][0]['reason'])

    def test_current_migration_is_byte_idempotent(self):
        before=self.db.read_bytes()
        self.assertIsNone(self.r.migrate()['backup'])
        self.assertEqual(self.db.read_bytes(),before)
