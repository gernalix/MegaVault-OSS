import base64
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

from ai.git_remote_roots import REMOTE


class RemoteGitTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name);self.repo=self.root/'runtime';self.repo.mkdir()
        self.git('init','-q','-b','main');self.git('config','user.name','Test');self.git('config','user.email','test@localhost')
        (self.repo/'README.md').write_text('old docs')
        (self.repo/'job.py').write_text('safe runtime code')
        self.git('add','.');self.git('commit','-qm','base');self.old=self.git('rev-parse','HEAD')
        (self.repo/'README.md').write_text('new docs');(self.repo/'NV.txt').write_text('2')
        self.git('add','.');self.git('commit','-qm','published docs');self.new=self.git('rev-parse','HEAD')
        self.bundle=self.root/'published.bundle';self.git('bundle','create',str(self.bundle),'refs/heads/main')
        self.git('checkout','-qb','runtime',self.old);self.git('branch','-D','main')
        self.origin='https://github.com/demo-org/example.git';self.git('remote','add','origin',self.origin)
        self.script=REMOTE.replace("'/var/lib/megavault/git-purification'",repr(str(self.root/'private')))

    def git(self,*args):
        return subprocess.check_output(['git','-C',str(self.repo),*args],stderr=subprocess.DEVNULL,text=True).strip()

    def call(self,operation='observe',review=None):
        payload=dict(root=str(self.repo),operation=operation)
        if review:
            payload.update(review=review,origin=self.origin,default='main',bundle_ref='refs/heads/main',
                           bundle=base64.b64encode(self.bundle.read_bytes()).decode())
        return subprocess.run(['python3','-c',self.script],input=json.dumps(payload),text=True,capture_output=True)

    def review(self,mode):
        state=json.loads(self.call().stdout)
        return dict(fingerprint=state['fingerprint'],expected_head=self.old,target_sha=self.new,
                    allowed_paths=['README.md','NV.txt'],mode=mode)

    def test_dirty_source_already_published_is_aligned_without_file_changes(self):
        (self.repo/'README.md').write_text('new docs');(self.repo/'NV.txt').write_text('2')
        (self.repo/'.gitignore').write_text('runtime-data\n');self.git('add','.gitignore')
        # A staged local addition must never be hidden by alignment.
        denied=self.call('align',self.review('already-published'));self.assertNotEqual(denied.returncode,0)
        self.git('rm','--cached','.gitignore');(self.repo/'.gitignore').unlink()
        before={p.name:p.read_bytes() for p in self.repo.iterdir() if p.is_file()}
        result=self.call('align',self.review('already-published'))
        self.assertEqual(result.returncode,0,result.stderr)
        self.assertEqual(self.git('rev-parse','HEAD'),self.new)
        self.assertEqual(before,{p.name:p.read_bytes() for p in self.repo.iterdir() if p.is_file()})
        receipt=json.loads(result.stdout);self.assertTrue((Path(receipt['preservation'])/'original-files.tar.gz').is_file())
        self.assertEqual(self.git('branch','--show-current'),'runtime')

    def test_clean_docs_update_preserves_runtime_code(self):
        result=self.call('align',self.review('docs-only'))
        self.assertEqual(result.returncode,0,result.stderr)
        self.assertEqual((self.repo/'job.py').read_text(),'safe runtime code')
        self.assertEqual(self.git('status','--porcelain'),'')

    def test_already_published_runtime_can_add_missing_new_documentation(self):
        (self.repo/'README.md').write_text('new docs')
        result=self.call('align',self.review('already-published'))
        self.assertEqual(result.returncode,0,result.stderr)
        self.assertEqual((self.repo/'NV.txt').read_text(),'2')
        self.assertEqual(self.git('status','--porcelain'),'')

    def test_unpublished_runtime_bytes_are_preserved_and_rejected(self):
        (self.repo/'README.md').write_text('unpublished owner work')
        result=self.call('align',self.review('already-published'))
        self.assertNotEqual(result.returncode,0)
        self.assertEqual(self.git('rev-parse','HEAD'),self.old)
        self.assertEqual((self.repo/'README.md').read_text(),'unpublished owner work')

    def test_changed_state_or_unreviewed_paths_are_rejected(self):
        review=self.review('docs-only');(self.repo/'owner.txt').write_text('new work')
        self.assertNotEqual(self.call('align',review).returncode,0)
        self.assertEqual(self.git('rev-parse','HEAD'),self.old)
        (self.repo/'owner.txt').unlink();review=self.review('docs-only');review['allowed_paths']=['NV.txt']
        self.assertNotEqual(self.call('align',review).returncode,0)
        self.assertEqual(self.git('rev-parse','HEAD'),self.old)


class RemotePurificationTests(unittest.TestCase):
    def setUp(self):
        from tests import test_git_purity as fixtures
        from ai import git_purity_store as store
        self.f=fixtures.GitPurityTests();self.f.setUp();self.addCleanup(self.f.doCleanups)
        self.db=self.f.db
        from unittest.mock import patch
        roots = patch('ai.git_remote_roots.reviewed_roots',
                      return_value={'R0031': (31, '/fixture/services/health', 'demo-org/example-health', 'demo-host')})
        roots.start()
        self.addCleanup(roots.stop)
        with store.connect(self.db) as conn:
            conn.execute("INSERT INTO projects(project_id,slug,name,status,maintenance_status) VALUES(31,'example-health','Oracle uptime','active','maintained')")
            conn.execute("INSERT INTO hosts VALUES('H0031','demo-host')")
            conn.execute('ALTER TABLE repositories ADD COLUMN runtime_path TEXT')
            conn.execute("INSERT INTO repositories(repository_id,project_id,location,kind,host_id,remote_url,repository_kind,canonical,runtime_path) VALUES('R0031',31,'/fixture/services/health','remote','H0031','https://github.com/demo-org/example-health','remote',1,'/fixture/services/health')")
        self.clean={'verified':True,'flags':dict.fromkeys(store.FLAGS,0)}

    def test_clean_remote_route_does_not_request_local_write_owner(self):
        from ai import git_purity as cli, git_remote_roots as remote
        from unittest.mock import patch
        before=self.db.read_bytes()
        with patch.object(remote,'collect',return_value=[self.clean]), \
             patch.object(cli,'WriteScope',side_effect=AssertionError('remote cannot get local writer')):
            result=cli.purify_project(self.db,[{'project_id':31}],repository_id='R0031')
        self.assertEqual(result['status'],'PASS');self.assertEqual(result['actions'],[])
        self.assertEqual(before,self.db.read_bytes())

    def test_unknown_dirty_or_unverified_flags_cannot_pass(self):
        from ai import git_remote_roots as remote
        from unittest.mock import patch
        import copy
        for field,value in [('dirty',1),('diverged',1),('remote_side_branches',1),('dirty',None)]:
            observation=copy.deepcopy(self.clean);observation['flags'][field]=value
            with patch.object(remote,'collect',return_value=[observation]):
                self.assertEqual(remote.verify(self.db,'R0031',31)['status'],'BLOCKED')
        for rows in [[],[{'verified':False,'flags':self.clean['flags']}]]:
            with patch.object(remote,'collect',return_value=rows):
                self.assertEqual(remote.verify(self.db,'R0031',31)['status'],'BLOCKED')

    def test_inactive_or_wrong_project_never_observed(self):
        from ai import git_remote_roots as remote, git_purity_store as store
        from unittest.mock import patch
        with patch.object(remote,'collect') as collect:
            with self.assertRaisesRegex(ValueError,'identity mismatch'):remote.verify(self.db,'R0031',1)
            with store.connect(self.db) as conn:conn.execute("UPDATE projects SET status='inactive' WHERE project_id=31")
            with self.assertRaisesRegex(ValueError,'inactive'):remote.verify(self.db,'R0031',31)
            collect.assert_not_called()

    def test_apply_still_requires_complete_project_metadata(self):
        from ai import git_purity as cli, git_remote_roots as remote
        from unittest.mock import patch
        item=dict(purificato=0,checked_at='now',stale=False,coverage={'complete':True})
        with patch.object(remote,'collect',return_value=[self.clean]), \
             patch.object(cli,'sync',return_value={}) as sync, \
             patch.object(cli,'overview',return_value=[item]):
            result=cli.purify_project(self.db,[{'project_id':31}],apply=True,repository_id='R0031')
        self.assertEqual(result['status'],'PARTIAL');sync.assert_called_once()
