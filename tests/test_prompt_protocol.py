import hashlib
import io
import json
from pathlib import Path
import sqlite3
import subprocess
import tempfile
import unittest
from contextlib import redirect_stdout
from unittest.mock import patch

from ai.prompt_codex import Registry, dispatch
from ai.prompt_protocol import CAPABILITY, REMOTE, REF, SELECTORS, ProtocolBootstrapBlocked, resolve


def resolver_report(revision, capability=CAPABILITY):
    sections=[]
    for selector in SELECTORS:
        name, separator, heading=selector.partition('#')
        text=(f"# Codex Pn protocol\nPROMPT_RUNTIME_CAPABILITY={capability}\n"
              if selector=='PN_PROTOCOL.md' else f"## {heading or 'Preamble'}\nverified {revision}\n")
        sections.append({'path':'ai/'+name,'heading':heading if separator else None,
                         'sha256':hashlib.sha256(text.encode()).hexdigest(),'text':text})
    return {'revision':revision,'ref':REF,'remote':REMOTE,'remote_verified':True,'sections':sections}


class PromptProtocolResolutionTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.repo=Path(self.temp.name);(self.repo/'tools').mkdir()
        (self.repo/'tools/protocol_resolver.py').write_text('# fixture')

    def runner(self,revisions,capability=CAPABILITY,fail=False,runtime='1'*40):
        calls={'resolver':0}
        def run(command,**kwargs):
            if command[0]=='git':
                return subprocess.CompletedProcess(command,0,runtime+'\n','')
            if fail:
                return subprocess.CompletedProcess(command,2,json.dumps({'status':'BLOCKED','reason':'git_ls-remote_failed'}),'')
            revision=revisions[min(calls['resolver'],len(revisions)-1)];calls['resolver']+=1
            return subprocess.CompletedProcess(command,0,json.dumps(resolver_report(revision,capability)),'')
        return run,calls

    def test_each_task_gets_current_master_while_dirty_and_stale_runtime_is_distinct(self):
        (self.repo/'untracked.txt').write_text('ordinary local dirt')
        run,calls=self.runner(['a'*40,'b'*40])
        first=resolve(self.repo,run=run);second=resolve(self.repo,run=run)
        self.assertEqual(first['policy']['revision'],'a'*40)
        self.assertEqual(second['policy']['revision'],'b'*40)
        self.assertEqual(calls['resolver'],2)
        self.assertEqual(second['runtime']['state'],'compatible_not_synchronized')
        self.assertEqual(second['git_purity'],{'state':'not_checked','required_for_protocol_read':False})
        self.assertTrue((self.repo/'untracked.txt').is_file())

    def test_remote_failure_and_old_runtime_capability_fail_closed(self):
        run,_=self.runner(['a'*40],fail=True)
        with self.assertRaisesRegex(ProtocolBootstrapBlocked,'git_ls-remote_failed'):
            resolve(self.repo,run=run)
        run,_=self.runner(['a'*40],capability='future-capability')
        with self.assertRaisesRegex(ProtocolBootstrapBlocked,'runtime_capability_mismatch'):
            resolve(self.repo,run=run)


class PromptProtocolDispatchTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name);self.db=self.root/'registry.sqlite'
        with sqlite3.connect(self.db) as c:
            c.executescript('CREATE TABLE projects(project_id INTEGER PRIMARY KEY); INSERT INTO projects VALUES(23);')
        self.registry=Registry(self.db);self.registry.migrate()
        self.body=self.root/'prompt.txt';self.body.write_text('Immutable exact body\n')
        self.description=self.root/'description.txt';self.description.write_text('Esegue il corpo immutabile usato dalla verifica mirata.')
        self.args=['prompt','create','--request-key','fresh-one','--project-id','23','--title','Fresh',
                   '--prompt-file',str(self.body),'--description-file',str(self.description),'--goal','true',
                   '--model','gpt-5.6-sol','--reasoning','medium','--megavault-mode','STRICT','--origin','codex']
        from ai.batches import Batches
        self.args+=['--batch-choice','singleton','--batch-review',Batches(self.registry).catalog()['review_sha256']]
        self.receipt={'policy':{'state':'remote_verified','revision':'a'*40},
                      'runtime':{'state':'compatible_not_synchronized','revision':'1'*40,'capability':CAPABILITY},
                      'git_purity':{'state':'not_checked','required_for_protocol_read':False}}

    def invoke(self,args,resolution):
        output=io.StringIO()
        mocked={'side_effect':resolution} if isinstance(resolution,Exception) else {'return_value':resolution}
        with patch('ai.prompt_protocol.resolve',**mocked),redirect_stdout(output):
            code=dispatch(args,self.db)
        return code,json.loads(output.getvalue())

    def test_create_and_launch_return_receipt_without_losing_prompt_metadata(self):
        code,created=self.invoke(self.args,self.receipt)
        self.assertEqual(code,0);self.assertEqual(created['protocol_resolution'],self.receipt)
        self.assertEqual(created['prompt_sha256'],hashlib.sha256(self.body.read_bytes()).hexdigest())
        identity={key:created[key] for key in ('prompt_id','registration_sha256','prompt_sha256','prompt_body')}
        code,launched=self.invoke(['prompt','launch','P1','--chat-id','11111111-1111-4111-8111-111111111111'],self.receipt)
        self.assertEqual(code,0);self.assertEqual(launched['protocol_resolution'],self.receipt)
        self.assertEqual(identity,{key:launched[key] for key in identity})
        self.assertEqual(launched['status'],'launched')

    def test_resolution_failure_precedes_create_and_launch_mutations(self):
        blocked=ProtocolBootstrapBlocked('protocol_bootstrap_blocked:git_ls-remote_failed')
        code,result=self.invoke(self.args,blocked)
        self.assertEqual(code,2);self.assertIn('git_ls-remote_failed',result['error'])
        with sqlite3.connect(self.db) as c:self.assertEqual(c.execute('SELECT count(*) FROM prompt_codex').fetchone()[0],0)
        existing=self.registry.create(dict(request_key='existing',project_id=23,title='Existing',
            human_description='Esegue la registrazione esistente senza modificarne i dati.',prompt_body='body',
            is_goal=True,model='gpt-5.6-sol',reasoning='medium',megavault_mode='STRICT',origin='codex'))
        code,_=self.invoke(['prompt','launch','P1','--chat-id','11111111-1111-4111-8111-111111111111'],blocked)
        self.assertEqual(code,2)
        after=self.registry.show('P1')
        self.assertEqual(after['status'],'registered')
        self.assertEqual(after['registration_sha256'],existing['registration_sha256'])


if __name__ == '__main__':
    unittest.main()
