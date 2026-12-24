import hashlib
import json
from pathlib import Path
import sqlite3
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from ai.git_reconcile import prepare,resume
from ai import runtime_db
from ai.git_purity_store import ClosingConnection


class ReconcileTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name);self.source=self.root/'source';self.target=self.root/'task'
        self.archive=self.root/'private'
        self.git('init','-q','-b','master',str(self.source),repo=self.root)
        self.git('config','user.email','test@localhost');self.git('config','user.name','Test')
        self.base=b'def local_feature(value="old local"):\n    return value\n\n\n\ndef remote_feature():\n    return "old remote"\n'
        (self.source/'feature.py').write_bytes(self.base)
        self.git('add','feature.py');self.git('commit','-qm','base')
        self.git('worktree','add','-qb','task/P52',str(self.target))

    def git(self,*args,repo=None,check=True):
        return subprocess.run(['git','-C',str(repo or self.source),*args],capture_output=True,check=check)

    def remote_change(self,data):
        (self.target/'feature.py').write_bytes(data)
        self.git('add','feature.py',repo=self.target);self.git('commit','-qm','remote feature',repo=self.target)

    def test_simple_dirty_and_untracked_preserved_union_retry(self):
        local=self.base.replace(b'old local',b'local works')
        remote=self.base.replace(b'old remote',b'remote works')
        (self.source/'feature.py').write_bytes(local)
        (self.source/'new.py').write_text('def new_feature(): return 52\n')
        (self.source/'generated.log').write_text('local generated artifact')
        self.remote_change(remote)
        state=self.git('status','--porcelain=v1','-z').stdout
        result=prepare(self.source,self.target,self.archive,['feature.py','new.py'],{'generated.log':'generated runtime log kept at original source'})
        self.assertEqual(result['status'],'IN INTEGRAZIONE')
        functions={};exec((self.target/'feature.py').read_bytes(),functions)
        self.assertEqual(functions['local_feature'](),'local works')
        self.assertEqual(functions['remote_feature'](),'remote works')
        self.assertEqual((self.target/'new.py').read_bytes(),(self.source/'new.py').read_bytes())
        self.assertEqual((self.source/'feature.py').read_bytes(),local)
        self.assertEqual(self.git('status','--porcelain=v1','-z').stdout,state)
        self.assertTrue((self.source/'generated.log').is_file());self.assertFalse((self.target/'generated.log').exists())
        receipt=Path(result['preservation'])/'provenance.json'
        self.assertEqual(json.loads(receipt.read_text())['entries'],result['entries'])
        self.assertEqual(receipt.stat().st_mode & 0o777,0o600)
        # Commit only the reviewed union in the owned task tree; the caller
        # hands this branch to the existing writer/CI, never the source master.
        self.git('add','feature.py','new.py',repo=self.target);self.git('commit','-qm','both features',repo=self.target)
        retry=prepare(self.source,self.target,self.archive,['feature.py','new.py'],{'generated.log':'generated runtime log kept at original source'})
        self.assertEqual(retry['status'],'IN INTEGRAZIONE')
        self.assertFalse(self.git('status','--porcelain',repo=self.target).stdout)
        self.assertEqual(receipt.read_text(),json.dumps(json.loads(receipt.read_text()),ensure_ascii=False,indent=2))

    def test_resume_can_classify_reviewed_local_artifacts_without_new_capture(self):
        (self.source/'feature.py').write_bytes(self.base.replace(b'old local',b'valid local feature'))
        (self.source/'runtime.log').write_text('preserved local runtime output')
        result=prepare(self.source,self.target,self.archive,['feature.py'])
        self.assertEqual(result['status'],'RICHIEDE AI')
        provenance=Path(result['preservation'])/'provenance.json'
        resumed=resume(self.source,self.target,provenance,{'runtime.log':'Runtime output stays at original source, not published'})
        self.assertEqual(resumed['status'],'IN INTEGRAZIONE')
        self.assertEqual(len(list(self.archive.glob('capture-*'))),1)
        self.assertEqual((self.source/'runtime.log').read_text(),'preserved local runtime output')
        self.assertFalse((self.target/'runtime.log').exists())
        self.assertTrue(list((provenance.parent/'disposition-reviews').glob('*.json')))
        with self.assertRaisesRegex(ValueError,'prepared source'):
            resume(self.source,self.target,provenance,{'feature.py':'cannot hide feature'})

    def test_prepared_reconciliation_resumes_after_test_failure_without_new_capture(self):
        (self.source/'feature.py').write_bytes(self.base.replace(b'old local',b'published local'))
        result=prepare(self.source,self.target,self.archive,['feature.py'])
        receipt=Path(result['preservation'])/'provenance.json'
        captures=list(self.archive.iterdir())
        self.assertEqual(resume(self.source,self.target,receipt),result)
        self.assertEqual(list(self.archive.iterdir()),captures)
        (self.target/'feature.py').write_bytes(b'unreviewed task contents')
        with self.assertRaisesRegex(ValueError,'task contents changed'):
            resume(self.source,self.target,receipt)

    def test_resume_rejects_changed_source_index_and_head(self):
        (self.source/'feature.py').write_bytes(self.base.replace(b'old local',b'published local'))
        result=prepare(self.source,self.target,self.archive,['feature.py'])
        receipt=Path(result['preservation'])/'provenance.json'
        self.git('add','feature.py')
        with self.assertRaisesRegex(ValueError,'source index changed'):
            resume(self.source,self.target,receipt)
        self.git('commit','-qm','concurrent source commit')
        with self.assertRaisesRegex(ValueError,'head changed'):
            resume(self.source,self.target,receipt)

    def test_real_conflict_ai_resolution_preserves_both_behaviors(self):
        local=self.base.replace(b'return value',b'return value.lower()')
        remote=self.base.replace(b'return value',b'return value.strip()')
        (self.source/'feature.py').write_bytes(local);self.remote_change(remote)
        before=(self.target/'feature.py').read_bytes()
        result=prepare(self.source,self.target,self.archive,['feature.py'])
        self.assertEqual(result['status'],'RICHIEDE AI')
        self.assertEqual((self.target/'feature.py').read_bytes(),before)
        saved=Path(result['preservation'])/hashlib.sha256(b'feature.py').hexdigest()
        self.assertIn(b'<<<<<<<',(saved/'merge.txt').read_bytes())
        self.assertEqual((saved/'local.bin').read_bytes(),local)
        self.assertEqual((saved/'target.bin').read_bytes(),remote)
        # AI-authored semantic resolution composes both transformations on
        # the original API; neither contribution is chosen away.
        resolved=self.base.replace(b'return value',b'return value.strip().lower()')
        (self.target/'feature.py').write_bytes(resolved)
        functions={};exec(resolved,functions)
        self.assertEqual(functions['local_feature']('ABC'),'abc')
        self.assertEqual(functions['local_feature']('  spaces  '),'spaces')
        self.assertEqual(functions['local_feature']('  BOTH  '),'both')
        self.assertEqual(functions['remote_feature'](),'old remote')
        self.assertEqual((self.source/'feature.py').read_bytes(),local)
        self.assertEqual((saved/'target.bin').read_bytes(),remote)

    def test_no_partial_mutation_unknown_secret_staged_binary_delete(self):
        for mode in ('untracked','secret','binary','delete','staged'):
            with self.subTest(mode=mode):
                original=self.base
                if mode=='untracked':
                    (self.source/'unknown.txt').write_text('unclassified original')
                elif mode=='secret':
                    original = ('password="%s"\n' % ('fixture' * 3)).encode()
                elif mode=='binary':original=b'\0binary original'
                elif mode=='delete':(self.source/'feature.py').unlink()
                elif mode=='staged':
                    (self.source/'feature.py').write_bytes(b'staged contribution')
                    self.git('add','feature.py');original=b'local contribution'
                if mode not in ('delete','untracked'):(self.source/'feature.py').write_bytes(original)
                before=self.git('status','--porcelain',repo=self.target).stdout
                result=prepare(self.source,self.target,self.archive,['feature.py'] if mode!='untracked' else [])
                self.assertEqual(result['status'],'RICHIEDE AI')
                self.assertEqual(self.git('status','--porcelain',repo=self.target).stdout,before)
                # Restore only this disposable fixture for the next subcase.
                (self.source/'feature.py').write_bytes(self.base);self.git('add','feature.py')
                if mode=='untracked':(self.source/'unknown.txt').unlink()

    def test_sqlite_consistent_backup_and_p49_single_owner_cutover(self):
        live=self.source/'megavault.sqlite'
        with sqlite3.connect(live,factory=ClosingConnection) as c:
            c.execute('CREATE TABLE prompts(id INTEGER PRIMARY KEY, body TEXT, sha TEXT)')
            c.execute('INSERT INTO prompts VALUES(1,?,?)',('old record',hashlib.sha256(b'old record').hexdigest()))
        self.git('add','megavault.sqlite');self.git('commit','-qm','old Git snapshot')
        with sqlite3.connect(live,factory=ClosingConnection) as c:
            c.execute('INSERT INTO prompts VALUES(52,?,?)',('new live record',hashlib.sha256(b'new live record').hexdigest()))
        with sqlite3.connect(live,factory=ClosingConnection) as c:before=c.execute('SELECT * FROM prompts ORDER BY id').fetchall()
        result=prepare(self.source,self.target,self.archive,['megavault.sqlite'])
        self.assertEqual(result['status'],'RICHIEDE AI')
        self.assertIn('data owner',result['entries'][0]['reason'])
        parent=Path(result['preservation'])/hashlib.sha256(b'megavault.sqlite').hexdigest()
        backup=parent/'sqlite-backup.sqlite'
        with sqlite3.connect('file:'+str(backup)+'?mode=ro',uri=True,factory=ClosingConnection) as c:
            self.assertEqual(c.execute('SELECT * FROM prompts ORDER BY id').fetchall(),before)
            self.assertEqual(c.execute('PRAGMA integrity_check').fetchone()[0],'ok')
            self.assertFalse(c.execute('PRAGMA foreign_key_check').fetchall())
        runtime=self.root/'runtime/megavault.sqlite'
        with patch.object(runtime_db,'COMPATIBILITY_DB',live),patch.object(runtime_db,'RUNTIME_DB',runtime):
            runtime_db.cutover_runtime_database(backup=backup)
            self.assertTrue(live.samefile(runtime))
            runtime_db.cutover_runtime_database(backup=backup)
        with sqlite3.connect('file:'+str(runtime)+'?mode=ro',uri=True,factory=ClosingConnection) as c:
            self.assertEqual(c.execute('SELECT * FROM prompts ORDER BY id').fetchall(),before)
        self.assertTrue(live.is_symlink());self.assertEqual(runtime.stat().st_mode & 0o777,0o600)

    def test_ownership_and_path_boundaries(self):
        (self.source/'feature.py').write_bytes(self.base.replace(b'old local',b'local works'))
        with self.assertRaises(ValueError):prepare(self.source,self.source,self.archive,['feature.py'])
        with self.assertRaises(ValueError):prepare(self.source,self.target,self.source/'archive',['feature.py'])
        with self.assertRaises(ValueError):prepare(self.source,self.target,self.archive,['../outside'])
        (self.target/'busy').write_text('other task work')
        with self.assertRaisesRegex(ValueError,'occupied'):prepare(self.source,self.target,self.archive,['feature.py'])

    def test_unmerged_index_all_stages_preserved_for_ai(self):
        local=self.base.replace(b'return value',b'return value.lower()')
        remote=self.base.replace(b'return value',b'return value.strip()')
        self.remote_change(remote)
        (self.source/'feature.py').write_bytes(local)
        self.git('add','feature.py');self.git('commit','-qm','local feature')
        self.assertEqual(self.git('merge','--no-edit','task/P52',check=False).returncode,1)
        result=prepare(self.source,self.target,self.archive,['feature.py'])
        self.assertEqual(result['status'],'RICHIEDE AI')
        saved=Path(result['preservation'])/hashlib.sha256(b'feature.py').hexdigest()
        self.assertEqual((saved/'stage2.bin').read_bytes(),local)
        self.assertEqual((saved/'stage3.bin').read_bytes(),remote)
        self.assertEqual((saved/'stage1.bin').read_bytes(),self.base)
        self.assertEqual((self.target/'feature.py').read_bytes(),remote)


if __name__=='__main__':unittest.main()
