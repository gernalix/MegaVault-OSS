import concurrent.futures
import hashlib
import sqlite3
import subprocess
import sys
import json
import tempfile
import unittest
from pathlib import Path
from ai.prompt_codex import Registry
from ai.prompt_transport import cycle

class PromptTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.db=Path(self.tmp.name)/'vault.sqlite'
        with sqlite3.connect(self.db) as c:
            c.executescript("CREATE TABLE projects(project_id INTEGER PRIMARY KEY); INSERT INTO projects VALUES(23); CREATE TABLE legacy(id INTEGER PRIMARY KEY); INSERT INTO legacy VALUES(123456);")
        self.r=Registry(self.db); self.r.migrate(); self.r.migrate()
    def payload(self,key='one'):
        return dict(request_key=key,project_id=23,title='Title',human_description='Esegue il lavoro descritto nel prompt di questa verifica.',prompt_body=' exact\r\ntext\n',is_goal=True,model='gpt-6',reasoning='high',megavault_mode='STRICT')
    def test_sequence_immutable_exact_and_idempotent(self):
        for i in range(1,4):
            p=self.r.create(self.payload(str(i))); self.assertEqual(p['prompt_id'],'P'+str(i))
            self.assertEqual(p['prompt_body'],self.payload()['prompt_body'])
            self.assertEqual(p['prompt_sha256'],hashlib.sha256(p['prompt_body'].encode()).hexdigest())
        self.assertEqual(self.r.create(self.payload('1'))['prompt_id'],'P1')
        p=self.payload('1'); p['model']='other'
        with self.assertRaisesRegex(ValueError,'conflict'): self.r.create(p)
        with sqlite3.connect(self.db) as c:
            self.assertEqual(c.execute('SELECT id FROM legacy').fetchone()[0],123456)
            with self.assertRaises(sqlite3.IntegrityError): c.execute('DELETE FROM prompt_codex WHERE id=3')
        self.r.update('P3',{'status':'cancelled'})
        self.assertEqual(self.r.create(self.payload('4'))['prompt_id'],'P4')
    def test_concurrency_and_rollback(self):
        def create(key): return self.r.create(self.payload(key))['prompt_id']
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            ids=list(pool.map(create,[str(i) for i in range(20)]))
            retries=list(pool.map(create,['same']*8))
        self.assertEqual(len(set(ids)),20); self.assertEqual(set(retries),{'P21'})
        p=self.payload('bad'); p['project_id']=999
        with self.assertRaises(sqlite3.IntegrityError): self.r.create(p)
        self.assertEqual(self.r.create(self.payload('after'))['prompt_id'],'P22')
    def test_independent_process_allocations(self):
        def create(key):
            script = "import sys,json; from ai.prompt_codex import Registry; print(Registry(sys.argv[1]).create(json.loads(sys.argv[2]))['prompt_id'])"
            r=subprocess.run([sys.executable,"-c",script,str(self.db),json.dumps(self.payload(key))],capture_output=True,text=True,check=True)
            return r.stdout.strip()
        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
            ids=list(pool.map(create,["proc"+str(i) for i in range(12)]))
            retries=list(pool.map(create,["retry"]*6))
        self.assertEqual(len(set(ids)),12)
        self.assertEqual(set(retries),{"P13"})

    def test_cancelled_fixture_has_no_pending_fields(self):
        self.r.create(self.payload())
        self.r.update('P1',{'status':'cancelled'})
        self.assertEqual(self.r.pending(),[])
        self.assertTrue(self.r.show('P1')['verification']['COMPLETE'])

    def test_missing_constraint_is_not_valid(self):
        self.r.create(self.payload())
        with sqlite3.connect(self.db) as c: c.execute('DROP TRIGGER prompt_codex_no_delete')
        self.assertFalse(self.r.show('P1')['verification']['VALID'])

    def test_required_payload(self):
        for f in self.payload():
            p=self.payload(); del p[f]
            with self.subTest(f=f),self.assertRaises(ValueError): self.r.create(p)
        p=self.payload(); p['is_goal']=1
        with self.assertRaises(ValueError): self.r.create(p)
    def test_conditional_completion_and_corruption(self):
        p=self.r.create(self.payload()); self.assertTrue(p['verification']['VALID']); self.assertFalse(p['verification']['COMPLETE'])
        p=self.r.update('P1',{'chatgpt_source_url':'https://chatgpt.com/g/g-p-megavault/c/abc'})
        self.assertTrue(p['verification']['COMPLETE'])
        self.assertEqual(self.r.create(self.payload())['prompt_id'],'P1')
        p=self.r.update('P1',{'status':'launched'}); self.assertEqual(p['verification']['PENDING'][0]['field_name'],'codex_deeplink')
        p=self.r.update('P1',{'codex_deeplink':'codex://threads/11111111-1111-4111-8111-111111111111'}); self.assertTrue(p['verification']['COMPLETE'])
        self.r.bind('P1','22222222-2222-4222-8222-222222222222')
        self.assertEqual(len(self.r.show('P1')['chat_ids']),2)
        with self.assertRaises(ValueError): self.r.update('P1',{'chatgpt_source_url':'https://chatgpt.com.evil/c/abc'})
        with sqlite3.connect(self.db) as c: c.execute("UPDATE prompt_codex_pending_fields SET state='pending',resolved_at=NULL WHERE field_name='codex_deeplink'")
        self.assertFalse(self.r.show('P1')['verification']['VALID'])
    def test_transport_retries_authorization_and_reminders(self):
        self.r.create(self.payload()); sent=[]; events=[]
        def rpc(data):
            if data['action']=='events': return events[:]
            sent.append(data)
            if data['action']=='ack': events.clear(); return {'ack':True}
            return {'published':True,'message_id':20}
        state=Path(self.tmp.name)/'state.json'
        cycle(self.r,'7',rpc,state); cycle(self.r,'7',rpc,state)
        self.assertEqual(sum(s['action']=='publish' for s in sent),1)
        self.r.update('P1',{'status':'launched'})
        cycle(self.r,'7',rpc,state)
        self.assertEqual(sum(s['action']=='publish' for s in sent),2)
        events.append({'event_key':'e','payload':'{"user_id":8,"chat_id":7,"prompt_id":"P1","changes":{"status":"launched"}}'})
        cycle(self.r,'7',rpc,state); self.assertEqual(self.r.show('P1')['status'],'launched')
        with sqlite3.connect(self.db) as c: c.execute("UPDATE prompt_codex_pending_fields SET created_at='2000-01-01' WHERE state='pending'")
        cycle(self.r,'7',rpc,state); cycle(self.r,'7',rpc,state)
        self.assertEqual(sum(bool(s.get('reminder_key')) for s in sent),0)  # CCS owns both link fields

class PromptDescriptionTests(PromptTests):
    def test_description_is_atomic_required_and_immutable(self):
        p=self.payload();p.pop('human_description')
        with self.assertRaisesRegex(ValueError,'human_description'):self.r.create(p)
        result=self.r.create(self.payload())
        description=result['description_metadata']
        self.assertEqual(description['prompt_sha256'],result['prompt_sha256'])
        self.assertEqual(description['description_sha256'],hashlib.sha256(result['human_description'].encode()).hexdigest())
        changed=self.payload();changed['human_description']='Una descrizione diversa che deve essere rifiutata.'
        with self.assertRaisesRegex(ValueError,'description conflict'):self.r.create(changed)
        self.assertEqual(self.r.create(self.payload('next'))['prompt_id'],'P2')
        with sqlite3.connect(self.db) as c:
            with self.assertRaises(sqlite3.IntegrityError):c.execute("UPDATE prompt_codex_descriptions SET human_description='Una diversa descrizione.'")
            with self.assertRaises(sqlite3.IntegrityError):c.execute('DELETE FROM prompt_codex_descriptions')

    def test_legacy_migration_backup_and_body_reviewed_backfill(self):
        initial=self.r.create(self.payload())
        with sqlite3.connect(self.db) as c:c.execute('DROP TABLE prompt_codex_descriptions')
        migration=self.r.migrate()
        self.assertIsNotNone(migration['backup'])
        self.assertEqual(Path(migration['backup']).stat().st_mode&0o777,0o600)
        self.assertIsNone(self.r.migrate()['backup'])
        old=self.r.show('P1')
        self.assertTrue(old['verification']['VALID'])
        self.assertIsNone(old['human_description'])
        text='Controlla la funzione richiesta senza cambiare i dati originali.'
        with self.assertRaisesRegex(ValueError,'hash mismatch'):self.r.describe('P1',text,'0'*64)
        actual=self.r.describe('P1',text,old['prompt_sha256'])
        self.assertEqual(actual['registration_sha256'],initial['registration_sha256'])
        self.assertEqual(actual['prompt_body'],initial['prompt_body'])
        self.assertEqual(actual['human_description'],text)
        self.assertEqual(self.r.describe('P1',text,old['prompt_sha256'])['description_metadata'],actual['description_metadata'])
        with self.assertRaisesRegex(ValueError,'conflict'):self.r.describe('P1','Un testo diverso da quello già registrato.',old['prompt_sha256'])

    def test_description_hash_corruption_is_not_valid(self):
        self.r.create(self.payload())
        with sqlite3.connect(self.db) as c:
            c.execute('DROP TRIGGER prompt_codex_description_immutable')
            c.execute("UPDATE prompt_codex_descriptions SET description_sha256=?",('0'*64,))
        self.assertFalse(self.r.show('P1')['verification']['VALID'])
        self.assertIn('human_description_sha256',self.r.show('P1')['verification']['errors'])

class CancellationCompensationTests(PromptTests):
    def snapshot(self):
        with sqlite3.connect(self.db) as c:
            return '\n'.join(c.iterdump())

    def test_parent_cancel_refused_and_leaf_allowed(self):
        self.r.create(self.payload('parent'))
        for key,kind,parent in [('child','steer','P1'),('grandchild','followup','P2')]:
            p=self.payload(key); p.update(origin='codex',prompt_kind=kind,parent_prompt_id=parent)
            self.r.create(p)
        before=self.snapshot()
        with self.assertRaisesRegex(ValueError,'P2, P3'):
            self.r.update('P1',{'status':'cancelled','github_issue_ref':'https://github.com/a/b/issues/1'})
        self.assertEqual(before,self.snapshot())
        self.r.update('P3',{'status':'cancelled'})
        with self.assertRaisesRegex(ValueError,'P2'): self.r.update('P1',{'status':'cancelled'})
        self.r.update('P2',{'status':'cancelled'})
        self.r.update('P1',{'status':'cancelled'})

    def test_explicit_compensation_guards_preservation_and_retry(self):
        self.r.create(self.payload())
        self.r.bind('P1','11111111-1111-4111-8111-111111111111')
        cancelled=self.r.update('P1',{'status':'cancelled'})
        with self.r.writer() as c:
            fingerprint=self.r._compensation_fingerprint(c,1)
            preserved=self.r._preserved_digest(c,1)
        args=dict(reason='Compensa la cancellazione errata verificata nel batch sintetico.',
                  expected_status='cancelled',expected_updated_at=cancelled['updated_at'],
                  fingerprint=fingerprint,receipt_path=Path(self.tmp.name)/'receipt.json')
        before=self.snapshot()
        for field,value,error in [('reason',' ','reason required'),('expected_status','registered','expected status'),
                                  ('expected_updated_at','stale','expected state'),('fingerprint','0'*64,'fingerprint')]:
            bad=dict(args);bad[field]=value
            with self.assertRaisesRegex(ValueError,error):self.r.compensate_cancellation('P1',**bad)
            self.assertEqual(before,self.snapshot())
        with self.assertRaisesRegex(ValueError,'cancelled'):self.r.update('P1',{'status':'launched'})
        with self.assertRaisesRegex(ValueError,'cancelled'):self.r.update('P1',{'status':'launched','codex_deeplink':'codex://threads/22222222-2222-4222-8222-222222222222'})
        receipt=self.r.compensate_cancellation('P1',**args)
        self.assertEqual(receipt['state'],'committed')
        backup=Path(receipt['backup']);self.addCleanup(backup.unlink)
        self.assertEqual(backup.stat().st_mode&0o777,0o600)
        with sqlite3.connect(backup) as c:self.assertEqual(c.execute('SELECT status FROM prompt_codex').fetchone()[0],'cancelled')
        actual=self.r.show('P1')
        self.assertEqual(actual['status'],'registered');self.assertIsNone(actual['launched_at'])
        self.assertTrue(actual['verification']['VALID'])
        with self.r.writer() as c:
            self.assertEqual(fingerprint,self.r._compensation_fingerprint(c,1))
            self.assertEqual(preserved,self.r._preserved_digest(c,1))
        after=self.snapshot()
        self.assertEqual(receipt,self.r.compensate_cancellation('P1',**args))
        self.assertEqual(after,self.snapshot())
        # Recover the durable prepared receipt after a commit/report interruption.
        prepared=dict(receipt,state='prepared');args['receipt_path'].write_text(json.dumps(prepared))
        self.assertEqual(self.r.compensate_cancellation('P1',**args)['state'],'committed')
        self.assertEqual(after,self.snapshot())
        bad=dict(args,reason='Un motivo diverso deve fallire senza alterare la registrazione.')
        with self.assertRaisesRegex(ValueError,'receipt conflict'):self.r.compensate_cancellation('P1',**bad)
        self.assertEqual(after,self.snapshot())

    def test_parent_compensation_restores_descendant_validity(self):
        self.r.create(self.payload())
        p=self.payload('child');p.update(origin='codex',prompt_kind='steer',parent_prompt_id='P1');self.r.create(p)
        p=self.payload('grandchild');p.update(origin='codex',prompt_kind='followup',parent_prompt_id='P2');self.r.create(p)
        # Reproduce the historical faulty writer, not the guarded public update.
        with self.r.writer() as c:
            c.execute("UPDATE prompt_codex SET status='cancelled',updated_at='historical-error' WHERE id=1")
            self.r._sync(c,self.r._effective(c,c.execute('SELECT * FROM prompt_codex WHERE id=1').fetchone()))
            fingerprint=self.r._compensation_fingerprint(c,1)
        self.assertFalse(self.r.show('P2')['verification']['VALID'])
        self.assertFalse(self.r.show('P3')['verification']['VALID'])
        receipt=self.r.compensate_cancellation('P1',reason='Corregge la cancellazione storica erronea del parent sintetico.',
            expected_status='cancelled',expected_updated_at='historical-error',fingerprint=fingerprint,
            receipt_path=Path(self.tmp.name)/'receipt.json')
        self.addCleanup(Path(receipt['backup']).unlink)
        self.assertTrue(self.r.show('P2')['verification']['VALID'])
        self.assertTrue(self.r.show('P3')['verification']['VALID'])

    def test_compensation_prepared_receipt_recovers_rollback(self):
        from unittest.mock import patch
        self.r.create(self.payload())
        cancelled=self.r.update('P1',{'status':'cancelled'})
        fingerprint=cancelled['administrative_fingerprint']
        args=dict(reason='Corregge una cancellazione sintetica errata dopo una interruzione.',
                  expected_status='cancelled',expected_updated_at=cancelled['updated_at'],
                  fingerprint=fingerprint,receipt_path=Path(self.tmp.name)/'receipt.json')
        with patch.object(self.r,'_sync',side_effect=RuntimeError('synthetic interruption')):
            with self.assertRaisesRegex(RuntimeError,'interruption'):
                self.r.compensate_cancellation('P1',**args)
        prepared=json.loads(args['receipt_path'].read_text())
        self.addCleanup(Path(prepared['backup']).unlink)
        self.assertEqual(prepared['state'],'prepared')
        self.assertEqual(self.r.show('P1')['status'],'cancelled')
        result=self.r.compensate_cancellation('P1',**args)
        self.assertEqual(result['backup'],prepared['backup'])
        self.assertEqual(result['state'],'committed')
        self.assertEqual(self.r.show('P1')['status'],'registered')
