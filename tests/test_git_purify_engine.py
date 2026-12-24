import contextlib
import hashlib
import json
import os
import sqlite3
import sys
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from ai import git_purify_engine as engine


class FixtureScope:
    slug='test/repo'
    def __call__(self, *args): pass
    def delegate(self, function, *args, **kwargs):
        return function(*args, scope_guard=self, **kwargs)



class EngineTests(unittest.TestCase):
    def setUp(self):
        env=patch.dict(os.environ,PATH='/usr/bin:/bin');env.start();self.addCleanup(env.stop)
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name);self.repo=self.root/'repo';self.remote=self.root/'remote.git'
        self.g('init','--bare','-q','--initial-branch=main',str(self.remote),cwd=self.root)
        self.g('clone','-q',str(self.remote),str(self.repo),cwd=self.root)
        self.g('config','user.email','test@localhost');self.g('config','user.name','Test')
        (self.repo/'file').write_text('base\n');self.g('add','file');self.g('commit','-qm','base');self.g('push','-qu','origin','main')
        self.scope=FixtureScope()
        self.records={};self.cleaned=[]
        self.writer=type('Owner',(),{})()
        self.writer._task_by_branch=lambda slug,branch: (None,self.records[branch]) if branch in self.records else None
        self.writer.RepoLock=lambda slug:contextlib.nullcontext()
        self.writer.cleanup_task_after_merge=self.cleanup
        self.writer.finish_task=lambda repo,task_id,scope_guard,test_commands: {'status':'merged'}
        owned=patch.object(engine,'owner',return_value=self.writer);owned.start();self.addCleanup(owned.stop)
        settings=patch('ai.local_workflow.actions_setting',return_value={'enabled':False})
        self.settings=settings.start();self.addCleanup(settings.stop)

    def g(self,*args,cwd=None):
        return subprocess.check_output(['git',*args],cwd=cwd or self.repo,stderr=subprocess.DEVNULL,text=True).strip()

    def cleanup(self,slug,branch,expected_head,merge_sha,scope_guard=None):
        self.cleaned.append(branch)
        # Only disposable test refs. Production delegates to the existing owner.
        self.g('update-ref','-d','refs/heads/'+branch,expected_head)
        return {'status':'merged','cleanup':['local-branch']}

    def execute(self,apply=False,prs=None):
        return engine.execute(self.repo,'test/repo',apply=apply,writer=self.writer,prs=[] if prs is None else prs,scope_guard=self.scope)

    def finish(self,*args,**kwargs):
        return engine.finish_prepared(*args,scope_guard=self.scope,**kwargs)

    def advance(self):
        clone=self.root/'other';self.g('clone','-q',str(self.remote),str(clone),cwd=self.root)
        self.g('config','user.email','test@localhost',cwd=clone);self.g('config','user.name','Test',cwd=clone)
        (clone/'remote').write_text('remote\n');self.g('add','remote',cwd=clone);self.g('commit','-qm','remote',cwd=clone)
        self.g('push','-q','origin','main',cwd=clone)
        return self.g('rev-parse','HEAD',cwd=clone)

    def test_clean_and_rerun_no_actions(self):
        for _ in range(2):
            r=self.execute(True);self.assertEqual(r['status'],'PASS');self.assertEqual(r['performed'],[])
        self.assertEqual(self.g('status','--porcelain'),'')

    def test_tree_state_batches_metadata_and_handles_newlines_in_git_paths(self):
        expected_head = self.g('rev-parse', 'HEAD')
        linked = self.root / 'linked checkout'
        self.g('worktree', 'add', '--quiet', '--detach', str(linked))
        marker = Path(self.g('rev-parse', '--git-path', 'index.lock', cwd=linked))
        marker.touch()
        with patch.object(engine, 'git', wraps=engine.git) as calls:
            state = engine.tree_state(linked)
        self.assertEqual(calls.call_count, 3)
        self.assertEqual(state['head'], expected_head)
        self.assertEqual(state['operation'], ['index.lock'])

        git_dir = self.root / 'git\nmetadata'
        (self.repo / '.git').rename(git_dir)
        (git_dir / 'MERGE_HEAD').write_text(expected_head + '\n')
        with patch.dict(os.environ, GIT_DIR=str(git_dir), GIT_WORK_TREE=str(self.repo)):
            with patch.object(engine, 'git', wraps=engine.git) as calls:
                state = engine.tree_state(self.repo)
        self.assertEqual(calls.call_count, 11)
        self.assertEqual(state['head'], expected_head)
        self.assertEqual(state['operation'], ['MERGE_HEAD'])

    def test_fast_forward_and_idempotence(self):
        sha=self.advance();self.g('fetch','-q','origin')
        r=self.execute();self.assertEqual(r['actions'][0]['action'],'fast_forward')
        r=self.execute(True);self.assertEqual(r['status'],'PASS');self.assertEqual(r['performed'],['fast_forward'])
        self.assertEqual(self.g('rev-parse','HEAD'),sha)
        self.assertEqual(self.execute(True)['performed'],[])

    def publish_existing_file(self):
        clone=self.root/'publisher';self.g('clone','-q',str(self.remote),str(clone),cwd=self.root)
        self.g('config','user.email','test@localhost',cwd=clone);self.g('config','user.name','Test',cwd=clone)
        (clone/'file').write_text('published contribution\n')
        self.g('add','file',cwd=clone);self.g('commit','-qm','published feature',cwd=clone)
        self.g('push','-q','origin','main',cwd=clone);self.g('fetch','-q','origin')
        return self.g('rev-parse','origin/main')

    def ref_review(self,sha=None):
        ref='refs/backup/email-recovery';head=self.g('rev-parse','HEAD')
        sha=sha or head;self.g('update-ref',ref,sha)
        review=self.root/'review.json';review.write_text(json.dumps({'repository':str(self.repo),'ref':ref,'expected_sha':sha,'replacement_commit':head,'canonical_sha':head,'chat_id':'feed0000-0000-4000-8000-000000000001','reason':'Exact duplicate recovery tree verified against canonical history'}))
        return review,ref

    def test_reviewed_duplicate_recovery_ref_is_preserved_before_retirement(self):
        review,ref=self.ref_review();before=(self.repo/'file').read_bytes()
        with patch.object(engine,'REF_PRESERVATION_ROOT',self.root/'preserved'):
            result=engine.archive_reviewed_ref(self.repo,review,scope_guard=self.scope)
            self.assertEqual(result['status'],'retired')
            self.assertEqual(engine.archive_reviewed_ref(self.repo,review,scope_guard=self.scope),result)
        self.assertEqual((self.repo/'file').read_bytes(),before)
        self.assertNotEqual(subprocess.run(['git','-C',str(self.repo),'show-ref','--verify',ref],capture_output=True).returncode,0)
        self.assertTrue((Path(result['preservation'])/'commits.bundle').is_file())

    def test_reviewed_integrated_codex_branch_requires_absent_checkout_and_no_pr(self):
        review,_=self.ref_review();data=json.loads(review.read_text())
        ref='refs/heads/codex/completed';sha=self.g('rev-parse','origin/main')
        self.g('branch','codex/completed',sha)
        data.update(ref=ref,expected_sha=sha,replacement_commit=sha);review.write_text(json.dumps(data))
        with patch.object(engine,'REF_PRESERVATION_ROOT',self.root/'preserved'),patch.object(engine,'read_prs',return_value=[{'head':{'ref':'codex/completed'}}]):
            with self.assertRaisesRegex(ValueError,'open PR'):engine.archive_reviewed_ref(self.repo,review,scope_guard=self.scope)
        self.assertEqual(self.g('rev-parse',ref),sha)
        with patch.object(engine,'REF_PRESERVATION_ROOT',self.root/'preserved'),patch.object(engine,'read_prs',return_value=[]):
            self.assertEqual(engine.archive_reviewed_ref(self.repo,review,scope_guard=self.scope)['status'],'retired')

    def test_reviewed_integrated_remote_branch_is_preserved_and_deleted_with_exact_lease(self):
        sha=self.g('rev-parse','origin/main');branch='chatgpt/completed'
        self.g('push','-q','origin','main:refs/heads/'+branch);self.g('fetch','-q','origin')
        review,_=self.ref_review();data=json.loads(review.read_text());ref='refs/remotes/origin/'+branch
        data.update(ref=ref,expected_sha=sha,replacement_commit=sha);review.write_text(json.dumps(data))
        with patch.object(engine,'REF_PRESERVATION_ROOT',self.root/'preserved'),patch.object(engine,'read_prs',return_value=[]):
            result=engine.archive_reviewed_ref(self.repo,review,scope_guard=self.scope)
        self.assertEqual(result['status'],'retired')
        self.assertFalse(self.g('ls-remote','origin','refs/heads/'+branch))
        self.assertTrue((Path(result['preservation'])/'commits.bundle').is_file())

    def test_reviewed_fix_branch_rejects_checkout_and_registered_owner(self):
        review,_=self.ref_review();data=json.loads(review.read_text())
        branch='fix/completed';sha=self.g('rev-parse','origin/main')
        self.g('branch',branch,sha);ref='refs/heads/'+branch
        data.update(ref=ref,expected_sha=sha,replacement_commit=sha);review.write_text(json.dumps(data))
        with patch.object(engine,'REF_PRESERVATION_ROOT',self.root/'preserved'),patch.object(engine,'read_prs',return_value=[]):
            self.records[branch]={'status':'queued'}
            with self.assertRaisesRegex(ValueError,'existing owner cleanup'):
                engine.archive_reviewed_ref(self.repo,review,scope_guard=self.scope)
            self.assertEqual(self.g('rev-parse',ref),sha)
            del self.records[branch]
            tree=self.root/'source';self.g('worktree','add','-q',str(tree),branch)
            with self.assertRaisesRegex(ValueError,'checked-out branch'):
                engine.archive_reviewed_ref(self.repo,review,scope_guard=self.scope)
            self.g('worktree','remove',str(tree))
            result=engine.archive_reviewed_ref(self.repo,review,scope_guard=self.scope)
        self.assertEqual(result['status'],'retired')
        self.assertTrue((Path(result['preservation'])/'commits.bundle').is_file())

    def test_reviewed_fix_remote_branch_uses_exact_lease(self):
        sha=self.g('rev-parse','origin/main');branch='fix/completed'
        self.g('push','-q','origin','main:refs/heads/'+branch);self.g('fetch','-q','origin')
        review,_=self.ref_review();data=json.loads(review.read_text())
        data.update(ref='refs/remotes/origin/'+branch,expected_sha=sha,replacement_commit=sha)
        review.write_text(json.dumps(data))
        with patch.object(engine,'REF_PRESERVATION_ROOT',self.root/'preserved'),patch.object(engine,'read_prs',return_value=[]):
            result=engine.archive_reviewed_ref(self.repo,review,scope_guard=self.scope)
        self.assertEqual(result['status'],'retired')
        self.assertFalse(self.g('ls-remote','origin','refs/heads/'+branch))

    def test_reviewed_integrated_unowned_branches_use_same_guards_for_every_namespace(self):
        for branch in ('feature/completed', 'task/old-unowned', 'phase-c-datasette'):
            with self.subTest(branch=branch):
                review,_=self.ref_review();data=json.loads(review.read_text());sha=self.g('rev-parse','origin/main')
                self.g('branch',branch,sha)
                data.update(ref='refs/heads/'+branch,expected_sha=sha,replacement_commit=sha);review.write_text(json.dumps(data))
                with patch.object(engine,'REF_PRESERVATION_ROOT',self.root/'preserved'),patch.object(engine,'read_prs',return_value=[]):
                    self.records[branch]={'status':'queued'}
                    with self.assertRaisesRegex(ValueError,'existing owner cleanup'):
                        engine.archive_reviewed_ref(self.repo,review,scope_guard=self.scope)
                    del self.records[branch]
                    result=engine.archive_reviewed_ref(self.repo,review,scope_guard=self.scope)
                self.assertEqual(result['status'],'retired')
                self.assertTrue((Path(result['preservation'])/'commits.bundle').is_file())
                self.assertEqual(self.g('branch','--show-current'),'main')

    def test_unowned_branch_with_same_tree_still_requires_integrated_commits(self):
        self.g('checkout','-qb','feature/unintegrated')
        self.g('commit','--allow-empty','-qm','unintegrated history')
        sha=self.g('rev-parse','HEAD');self.g('checkout','-q','main')
        review,_=self.ref_review();data=json.loads(review.read_text())
        data.update(ref='refs/heads/feature/unintegrated',expected_sha=sha);review.write_text(json.dumps(data))
        with patch.object(engine,'REF_PRESERVATION_ROOT',self.root/'preserved'),patch.object(engine,'read_prs',return_value=[]):
            with self.assertRaisesRegex(ValueError,'commits are not integrated'):
                engine.archive_reviewed_ref(self.repo,review,scope_guard=self.scope)
        self.assertEqual(self.g('rev-parse','refs/heads/feature/unintegrated'),sha)

    def direct_delete(self, branches, prs=()):
        return engine.delete_reviewed_integrated_branches(
            self.repo, 'test/repo', branches, scope_guard=self.scope,
            writer=self.writer, prs=list(prs))

    def test_reviewed_integrated_branch_deletion_needs_no_duplicate_bundle(self):
        old = self.g('rev-parse', 'HEAD')
        self.g('branch', 'local/completed', old)
        self.g('push', '-q', 'origin', old + ':refs/heads/remote/completed')
        self.g('fetch', '-q', 'origin')
        (self.repo/'file').write_text('new canonical content')
        self.g('commit', '-qam', 'advance canonical')
        self.g('push', '-q', 'origin', 'main')
        base = self.g('rev-parse', 'HEAD')
        self.assertEqual(self.execute(True)['status'], 'BLOCKED')
        with patch.object(engine, 'REF_PRESERVATION_ROOT', self.root/'preserved'):
            result = self.direct_delete(['local/completed='+old, 'remote/completed='+old])
        self.assertEqual(result['status'], 'PASS')
        self.assertEqual(len(result['performed']), 2)
        self.assertFalse((self.root/'preserved').exists())
        self.assertEqual(self.g('rev-parse', 'HEAD'), base)
        self.assertEqual(self.g('merge-base', old, base), old)
        self.assertFalse(self.g('ls-remote', 'origin', 'refs/heads/remote/completed'))
        self.assertFalse(self.g('for-each-ref', 'refs/heads/local/completed',
                                'refs/remotes/origin/remote/completed'))

    def test_direct_deletion_blocks_unknown_review_mismatches_and_open_work(self):
        sha = self.g('rev-parse', 'HEAD')
        branch = 'codex/completed'
        self.g('branch', branch, sha)
        self.g('push', '-q', 'origin', branch)
        self.g('fetch', '-q', 'origin')
        with self.assertRaisesRegex(ValueError, 'missing or changed'):
            self.direct_delete([branch+'='+'0'*40])
        with self.assertRaisesRegex(ValueError, 'canonical branch'):
            self.direct_delete(['main='+sha])
        with self.assertRaisesRegex(ValueError, 'owner, checkout or open PR'):
            self.direct_delete([branch+'='+sha], [{'number':1,'head':{'ref':'other'},
                                                  'base':{'ref':branch}}])
        self.records[branch] = {'status':'active'}
        with self.assertRaisesRegex(ValueError, 'owner, checkout or open PR'):
            self.direct_delete([branch+'='+sha])
        del self.records[branch]
        tree = self.root/'active'
        self.g('worktree','add','-q',str(tree),branch)
        with self.assertRaisesRegex(ValueError, 'owner, checkout or open PR'):
            self.direct_delete([branch+'='+sha])
        self.g('worktree','remove',str(tree))
        self.assertEqual(self.g('rev-parse','refs/heads/'+branch),sha)
        self.assertTrue(self.g('ls-remote','origin','refs/heads/'+branch))

    def test_direct_deletion_rejects_unintegrated_history_and_preserves_batch(self):
        sha = self.g('rev-parse', 'HEAD')
        self.g('branch', 'done', sha)
        self.g('checkout', '-qb', 'unpublished')
        self.g('commit', '--allow-empty', '-qm', 'distinct history')
        unique = self.g('rev-parse', 'HEAD')
        self.g('checkout', '-q', 'main')
        with self.assertRaisesRegex(ValueError, 'commits not integrated'):
            self.direct_delete(['done='+sha,'unpublished='+unique])
        self.assertEqual(self.g('rev-parse', 'done'), sha)
        self.assertEqual(self.g('rev-parse', 'unpublished'), unique)

    def test_direct_deletion_exact_remote_lease_protects_concurrent_update(self):
        sha = self.g('rev-parse', 'HEAD')
        for b in ('one','two'):
            self.g('push','-q','origin',sha+':refs/heads/'+b)
        self.g('fetch','-q','origin')
        self.g('checkout','-qb','concurrent')
        self.g('commit','--allow-empty','-qm','concurrent change')
        changed = self.g('rev-parse','HEAD')
        self.g('checkout','-q','main')
        real_git = engine.git
        def race(repo,*args):
            if args[:2] == ('push','--atomic'):
                self.g('push','-q','origin',changed+':refs/heads/two')
            return real_git(repo,*args)
        with patch.object(engine,'git',side_effect=race):
            with self.assertRaisesRegex(ValueError,'purification command failed'):
                self.direct_delete(['one='+sha,'two='+sha])
        self.assertEqual(self.g('ls-remote','origin','refs/heads/one').split()[0],sha)
        self.assertEqual(self.g('ls-remote','origin','refs/heads/two').split()[0],changed)

    def test_squash_archival_requires_the_exact_merged_pr_receipt(self):
        branch = 'task/reviewed-squash'
        self.g('checkout', '-qb', branch)
        (self.repo / 'file').write_text('published content\n')
        self.g('commit', '-qam', 'original PR commit')
        head = self.g('rev-parse', 'HEAD')
        self.g('push', '-qu', 'origin', branch)
        self.g('checkout', '-q', 'main')
        self.g('checkout', head, '--', 'file')
        self.g('commit', '-qm', 'squashed PR')
        replacement = self.g('rev-parse', 'HEAD')
        self.g('push', '-q', 'origin', 'main')
        canonical = self.advance()
        self.g('fetch', '-q', 'origin')
        self.assertNotEqual(head, replacement)
        remote_ref = 'refs/remotes/origin/' + branch
        review = self.root / 'squash-review.json'
        data = {
            'repository': str(self.repo), 'ref': remote_ref, 'expected_sha': head,
            'replacement_commit': replacement, 'canonical_sha': canonical,
            'chat_id': 'feed0000-0000-4000-8000-000000000001',
            'reason': 'Verified same tree and exact merged PR', 'merged_pr_number': '12',
        }
        pr = {
            'number': 12, 'state': 'closed', 'merged': True, 'merge_commit_sha': replacement,
            'head': {'ref': branch, 'sha': head, 'repo': {'full_name': 'test/repo'}},
            'base': {'ref': 'main', 'repo': {'full_name': 'test/repo'}},
        }
        review.write_text(json.dumps(data))
        original_run = engine.run

        def read_receipt(*args, **kwargs):
            if args[:2] == ('gh', 'api'):
                self.assertEqual(args, ('gh', 'api', 'repos/test/repo/pulls/12'))
                return json.dumps(pr)
            return original_run(*args, **kwargs)

        with (patch.object(engine, 'REF_PRESERVATION_ROOT', self.root / 'preserved'),
              patch.object(engine, 'run', side_effect=read_receipt),
              patch.object(engine, 'read_prs', return_value=[])):
            for invalid in (
                    {'merged': False},
                    {'head': {**pr['head'], 'sha': replacement}},
                    {'head': {**pr['head'], 'repo': {'full_name': 'test/fork'}}},
                    {'merge_commit_sha': canonical},
            ):
                with self.subTest(invalid=invalid), patch.dict(pr, invalid):
                    with self.assertRaisesRegex(ValueError, 'exact merged PR'):
                        engine.archive_reviewed_ref(self.repo, review, scope_guard=self.scope)
                    self.assertTrue(self.g('ls-remote', 'origin', 'refs/heads/' + branch))
            result = engine.archive_reviewed_ref(self.repo, review, scope_guard=self.scope)
            self.assertEqual(result['merged_pr_number'], 12)
            self.assertFalse(self.g('ls-remote', 'origin', 'refs/heads/' + branch))
            self.assertTrue((Path(result['preservation']) / 'commits.bundle').is_file())
            data['ref'] = 'refs/heads/' + branch
            review.write_text(json.dumps(data))
            self.assertEqual(engine.archive_reviewed_ref(self.repo, review, scope_guard=self.scope)['status'],
                             'retired')

            alias = 'fix/rebased-source'
            tree = self.g('rev-parse', head + '^{tree}')
            duplicate = self.g('commit-tree', tree, '-p', head + '^', '-m', 'rebased source')
            unrelated = self.g('commit-tree', tree, '-p', duplicate, '-m', 'additional unpublished commit')
            self.g('branch', alias, unrelated)
            data.update(ref='refs/heads/' + alias, expected_sha=unrelated, merged_pr_head_sha=head)
            review.write_text(json.dumps(data))
            with self.assertRaisesRegex(ValueError, 'not patch-equivalent'):
                engine.archive_reviewed_ref(self.repo, review, scope_guard=self.scope)
            self.assertEqual(self.g('rev-parse', data['ref']), unrelated)
            self.g('update-ref', data['ref'], duplicate, unrelated)
            data['expected_sha'] = duplicate
            review.write_text(json.dumps(data))
            result = engine.archive_reviewed_ref(self.repo, review, scope_guard=self.scope)
            self.assertEqual(result['merged_pr_head_sha'], head)
            self.assertTrue((Path(result['preservation']) / 'commits.bundle').is_file())

    def test_reviewed_local_commit_reissue_requires_same_parent_and_absent_remote(self):
        parent = self.g('rev-parse', 'HEAD')
        tree = self.g('rev-parse', 'HEAD^{tree}')
        original = self.g('commit-tree', tree, '-p', parent, '-m', 'original private metadata')
        reissue = self.g('commit-tree', tree, '-p', parent, '-m', 'reissued public metadata')
        self.g('merge', '--ff-only', reissue)
        self.g('push', '-q', 'origin', 'main')
        canonical = self.advance()
        self.g('fetch', '-q', 'origin')
        branch = 'codex/local-fixture'
        self.g('branch', branch, original)
        review = self.root / 'reissue-review.json'
        data = {
            'repository': str(self.repo), 'ref': 'refs/heads/' + branch, 'expected_sha': original,
            'replacement_commit': reissue, 'canonical_sha': canonical,
            'chat_id': 'feed0000-0000-4000-8000-000000000001',
            'reason': 'Reviewed same parent and tree with reissued commit identity',
            'reissued_local_commit': 'true',
        }
        with (patch.object(engine, 'REF_PRESERVATION_ROOT', self.root / 'preserved'),
              patch.object(engine, 'read_prs', return_value=[])):
            self.g('push', '-q', 'origin', branch)
            review.write_text(json.dumps(data))
            with self.assertRaisesRegex(ValueError, 'no remote branch'):
                engine.archive_reviewed_ref(self.repo, review, scope_guard=self.scope)
            self.g('push', '-q', 'origin', '--delete', branch)
            review.write_text(json.dumps({**data, 'replacement_commit': parent}))
            with self.assertRaisesRegex(ValueError, 'identical parent'):
                engine.archive_reviewed_ref(self.repo, review, scope_guard=self.scope)
            self.assertEqual(self.g('rev-parse', data['ref']), original)
            review.write_text(json.dumps(data))
            result = engine.archive_reviewed_ref(self.repo, review, scope_guard=self.scope)
        self.assertTrue(result['reissued_local_commit'])
        self.assertTrue((Path(result['preservation']) / 'commits.bundle').is_file())

    def test_recovery_ref_with_unpublished_tree_is_never_retired(self):
        self.g('checkout','-qb','unpublished');(self.repo/'file').write_text('unpublished data')
        self.g('commit','-qam','unpublished');sha=self.g('rev-parse','HEAD');self.g('checkout','-q','main')
        review,ref=self.ref_review(sha)
        with patch.object(engine,'REF_PRESERVATION_ROOT',self.root/'preserved'):
            with self.assertRaisesRegex(ValueError,'unpublished contents'):
                engine.archive_reviewed_ref(self.repo,review,scope_guard=self.scope)
        self.assertEqual(self.g('rev-parse',ref),sha)

    def test_apply_recovers_merged_receipts_only_for_queued_branches_without_open_pr(self):
        branch='task/old-receipt';self.g('branch',branch)
        self.records[branch]={'task_id':'old-receipt','status':'queued'}
        calls=[]
        def recover(slug,name,*,scope_guard):
            scope_guard(self.repo,slug);calls.append(name)
            self.g('update-ref','-d','refs/heads/'+name)
            return {'status':'merged'}
        self.writer.recover_merged_task=recover
        self.assertEqual(self.execute()['status'],'BLOCKED');self.assertEqual(calls,[])
        self.execute(True,prs=[{'number':1,'head':{'ref':branch}}]);self.assertEqual(calls,[])
        result=self.execute(True)
        self.assertEqual(result['status'],'PASS');self.assertEqual(calls,[branch])
        self.assertEqual(result['performed'][0]['recover_merged_task'],branch)

    def test_already_published_working_copy_fast_forwards_without_discarding_content(self):
        sha=self.publish_existing_file();content=b'published contribution\n'
        (self.repo/'file').write_bytes(content)
        self.assertEqual(self.execute()['status'],'PARTIAL')
        result=self.execute(True)
        self.assertEqual(result['status'],'PASS')
        self.assertEqual(self.g('rev-parse','HEAD'),sha)
        self.assertEqual((self.repo/'file').read_bytes(),content)
        self.assertEqual(self.g('status','--porcelain'),'')

    def test_published_new_untracked_source_is_acknowledged_but_unpublished_is_not(self):
        self.publish_existing_file();clone=self.root/'publisher'
        (clone/'feature.py').write_text('published new feature\n')
        self.g('add','feature.py',cwd=clone);self.g('commit','-qm','new published feature',cwd=clone)
        self.g('push','-q','origin','main',cwd=clone);self.g('fetch','-q','origin')
        (self.repo/'file').write_text('published contribution\n')
        (self.repo/'feature.py').write_text('unpublished owner contribution\n')
        self.assertEqual(self.execute(True)['status'],'BLOCKED')
        (self.repo/'feature.py').write_text('published new feature\n')
        result=self.execute(True);self.assertEqual(result['status'],'PASS')
        self.assertEqual((self.repo/'feature.py').read_text(),'published new feature\n')
        self.assertEqual(self.g('status','--porcelain'),'')

    def test_failed_published_fast_forward_restores_original_index(self):
        self.publish_existing_file();content=b'published contribution\n'
        (self.repo/'file').write_bytes(content)
        original=engine.git;before=self.g('status','--porcelain');head=self.g('rev-parse','HEAD')
        def fail_merge(repo,*args):
            if args[:2]==('merge','--ff-only'):raise ValueError('injected merge failure')
            return original(repo,*args)
        with patch.object(engine,'git',side_effect=fail_merge):
            with self.assertRaises(ValueError):self.execute(True)
        self.assertEqual(self.g('status','--porcelain'),before)
        self.assertEqual(self.g('rev-parse','HEAD'),head)
        self.assertEqual((self.repo/'file').read_bytes(),content)

    def test_unpublished_or_staged_contributions_still_block_fast_forward(self):
        self.publish_existing_file();head=self.g('rev-parse','HEAD')
        (self.repo/'file').write_text('unpublished contribution\n')
        self.assertEqual(self.execute(True)['status'],'BLOCKED')
        self.assertEqual((self.repo/'file').read_text(),'unpublished contribution\n')
        (self.repo/'file').write_text('published contribution\n');self.g('add','file')
        self.assertEqual(self.execute(True)['status'],'BLOCKED')
        self.assertEqual(self.g('rev-parse','HEAD'),head)

    def test_equal_default_missing_upstream_is_repaired_mechanically(self):
        self.g('branch','--unset-upstream')
        r=self.execute(True)
        self.assertEqual(r['status'],'PASS');self.assertIn('set_default_upstream',r['performed'])
        self.assertEqual(self.g('rev-parse','--abbrev-ref','@{upstream}'),'origin/main')

    def test_integrated_terminal_branch_delegates_cleanup(self):
        self.g('branch','task/done');self.records['task/done']={'status':'merged','task_id':'done'}
        r=self.execute(True);self.assertEqual(r['status'],'PASS');self.assertEqual(self.cleaned,['task/done'])
        self.assertEqual(self.execute(True)['performed'],[])

    def test_merged_branch_is_deleted_while_unrelated_active_branch_stays_protected(self):
        self.g('branch','task/done');self.records['task/done']={'status':'merged','task_id':'done'}
        self.g('branch','task/active');self.records['task/active']={'status':'active','task_id':'active'}
        result=self.execute(True,prs=[{'number':7,'head':{'ref':'task/active'}}])
        self.assertEqual(result['status'],'BLOCKED')
        self.assertEqual(self.cleaned,['task/done'])
        self.assertEqual(self.g('branch','--list','task/done'),'')
        self.assertIn('task/active',self.g('branch','--list','task/active'))

    def test_untracked_preserved_no_cleanup_or_ff(self):
        sha=self.g('rev-parse','HEAD');self.advance();self.g('fetch','-q','origin')
        (self.repo/'untracked').write_text('recoverable work')
        r=self.execute(True);self.assertEqual(r['status'],'BLOCKED');self.assertEqual(r['requires_ai'],[])
        self.assertEqual(self.g('rev-parse','HEAD'),sha);self.assertEqual((self.repo/'untracked').read_text(),'recoverable work')

    def test_active_worktree_and_pr_are_blockers_not_ai(self):
        task=self.root/'active';self.g('worktree','add','-qb','task/active',str(task))
        self.records['task/active']={'status':'active','task_id':'active'}
        r=self.execute(True,prs=[{'number':7,'head':{'ref':'task/active'}}])
        self.assertEqual(r['status'],'BLOCKED');self.assertEqual(r['requires_ai'],[])
        self.assertTrue(task.is_dir());self.assertEqual(self.cleaned,[])
        self.assertTrue(any(b.get('pr')==7 for b in r['blockers']))

    def test_ignored_files_veto_gc_even_terminal_integrated(self):
        task=self.root/'done';self.g('worktree','add','-qb','task/done',str(task))
        self.records['task/done']={'status':'merged','task_id':'done'}
        (task/'.gitignore').write_text('private.db\n');self.g('add','.gitignore',cwd=task);self.g('commit','-qm','ignore',cwd=task)
        # Integrate only in this disposable fixture.
        self.g('merge','--ff-only','task/done');self.g('push','-q','origin','main')
        (task/'private.db').write_bytes(b'only recoverable ignored artifact')
        r=self.execute(True);self.assertEqual(r['status'],'BLOCKED');self.assertTrue((task/'private.db').exists());self.assertEqual(self.cleaned,[])

    def test_semantic_conflict_preserved_no_ai_for_standard_commands(self):
        self.g('checkout','-qb','task/conflict');(self.repo/'file').write_text('branch\n');self.g('commit','-qam','branch')
        self.g('checkout','main');(self.repo/'file').write_text('main\n');self.g('commit','-qam','main');self.g('push','-q','origin','main')
        subprocess.run(['git','merge','task/conflict'],cwd=self.repo,capture_output=True)
        before=self.g('status','--porcelain')
        r=self.execute(True);self.assertEqual(r['status'],'BLOCKED');self.assertTrue(r['requires_ai'])
        self.assertEqual(self.g('status','--porcelain'),before)

    def test_remote_advance_before_action_fails_closed(self):
        self.advance();self.g('fetch','-q','origin');head=self.g('rev-parse','HEAD')
        original=engine.inventory;calls=0
        def changing(*args,**kwargs):
            nonlocal calls
            calls+=1
            state=original(*args,**kwargs)
            if calls==2:state['fingerprint']='changed'
            return state
        with patch.object(engine,'inventory',side_effect=changing):
            result=self.execute(True)
        self.assertEqual(result['status'],'BLOCKED');self.assertEqual(self.g('rev-parse','HEAD'),head)

    def test_unknown_owner_not_deleted_even_ancestor(self):
        self.g('branch','unattributed')
        result=self.execute(True);self.assertEqual(result['status'],'BLOCKED');self.assertEqual(result['requires_ai'],[])
        self.assertEqual(self.g('rev-parse','unattributed'),self.g('rev-parse','main'))

    def test_fetches_missing_objects_before_safe_fast_forward(self):
        sha=self.advance()
        self.assertEqual(self.execute(True)['status'],'PASS')
        self.assertEqual(self.g('rev-parse','HEAD'),sha)

    def test_owner_slug_case_is_preserved(self):
        self.writer._repo_slug=lambda repo:'Test/Repo'
        called=[]
        self.writer._task_by_branch=lambda slug,branch: called.append(slug)
        self.g('branch','task/done')
        self.execute()
        self.assertEqual(called,['Test/Repo'])

    def test_publish_requires_tests_and_never_sweeps_unreviewed_files(self):
        self.g('checkout','-qb','task/P1')
        (self.repo/'reviewed').write_text('reviewed work')
        result={'status':'IN INTEGRAZIONE','entries':[{'status':'PREPARATA','path':'reviewed'}]}
        self.assertEqual(self.finish(result,self.repo,self.repo,'P1',[])['status'],'BLOCCATA')
        r=self.finish(result,self.repo,self.repo,'P1',[[sys.executable,'-c',"open('unreviewed','w').write('new')"]])
        self.assertEqual(r['status'],'BLOCCATA');self.assertIn('unreviewed',r['reason'])
        self.assertEqual(self.g('diff','--cached','--name-only'),'')

    def test_publish_failed_test_does_not_queue_owner(self):
        self.g('checkout','-qb','task/P1')
        result={'status':'IN INTEGRAZIONE','entries':[]}
        r=self.finish(result,self.repo,self.repo,'P1',[[sys.executable,'-c','raise SystemExit(9)']])
        self.assertEqual(r['test_exit_code'],9)
        self.assertNotIn('publication',r)

    def test_publish_passes_checks_to_existing_owner_for_the_combined_candidate(self):
        self.g('checkout','-qb','task/P1')
        (self.repo/'reviewed').write_text('reviewed union')
        main=self.g('rev-parse','main')
        result={'status':'IN INTEGRAZIONE','entries':[{'status':'PREPARATA','path':'reviewed'}]}
        commands = [[sys.executable,'-c',"assert open('reviewed').read()=='reviewed union'"]]

        def finish_task(repo, task_id, scope_guard, test_commands):
            self.assertEqual((repo, task_id, scope_guard), (self.repo, 'P1', self.scope))
            self.assertEqual(test_commands, commands)
            self.assertEqual(self.g('show', 'HEAD:reviewed'), 'reviewed union')
            return {'status': 'blocked', 'integration_reason': 'local-test-failed',
                    'candidate_sha': 'f' * 40}

        self.writer.finish_task = finish_task
        r=self.finish(result,self.repo,self.repo,'P1',commands)
        self.assertEqual(r['publication']['status'],'blocked');self.assertEqual(r['tests_passed'],1)
        self.assertEqual(r['publication']['reason'], 'local-test-failed')
        self.assertEqual(r['publication']['candidate_sha'], 'f' * 40)
        self.assertIsNone(r['publication']['catalog_status'])
        self.assertEqual(self.g('rev-parse','main'),main);self.assertEqual(self.g('status','--porcelain'),'')

    def test_publication_reports_pending_catalog_without_exposing_owner_paths(self):
        self.g('checkout', '-qb', 'task/P1')
        result = {'status': 'IN INTEGRAZIONE', 'entries': []}
        self.writer.finish_task = lambda repo, task_id, scope_guard, test_commands: {
            'status': 'catalog-pending', 'merge_sha': 'f' * 40,
            'catalog': {'status': 'pending', 'reason': 'manifest-readback-failed', 'outbox': '/private/path'},
        }
        receipt = self.finish(result, self.repo, self.repo, 'P1', [[sys.executable, '-c', 'pass']])
        self.assertEqual(receipt['publication']['catalog_status'], 'pending')
        self.assertEqual(receipt['publication']['catalog_reason'], 'manifest-readback-failed')
        self.assertNotIn('/private/path', json.dumps(receipt))

    def test_publish_does_not_commit_when_owner_cannot_validate_candidate(self):
        self.g('checkout', '-qb', 'task/P1')
        (self.repo / 'reviewed').write_text('preserve uncommitted')
        head = self.g('rev-parse', 'HEAD')
        result = {'status': 'IN INTEGRAZIONE', 'entries': [{'status': 'PREPARATA', 'path': 'reviewed'}]}
        self.writer.finish_task = lambda repo, task_id, scope_guard: self.fail('unguarded owner called')
        receipt = self.finish(result, self.repo, self.repo, 'P1', [[sys.executable, '-c', 'pass']])
        self.assertEqual(receipt['status'], 'BLOCCATA')
        self.assertEqual(self.g('rev-parse', 'HEAD'), head)
        self.assertEqual(self.g('status', '--porcelain'), '?? reviewed')

    def test_publish_requires_known_actions_setting(self):
        self.g('checkout', '-qb', 'task/P1')
        (self.repo / 'reviewed').write_text('preserve uncommitted')
        result = {'status': 'IN INTEGRAZIONE', 'entries': [{'status': 'PREPARATA', 'path': 'reviewed'}]}
        head = self.g('rev-parse', 'HEAD')
        for enabled in (None, "false", 1):
            with self.subTest(enabled=enabled):
                self.settings.return_value = {'enabled': enabled}
                receipt = self.finish(result, self.repo, self.repo, 'P1', [[sys.executable, '-c', 'pass']])
                self.assertEqual(receipt['status'], 'BLOCCATA')
                self.assertIn('Actions', receipt['reason'])
                self.assertNotIn('publication', receipt)
                self.assertEqual(self.g('rev-parse', 'HEAD'), head)

    def test_enabled_actions_allow_verified_publication_without_changing_settings(self):
        self.g('checkout', '-qb', 'task/P1')
        (self.repo / 'reviewed').write_text('reviewed content')
        result = {'status': 'IN INTEGRAZIONE', 'entries': [{'status': 'PREPARATA', 'path': 'reviewed'}]}
        self.settings.return_value = {'enabled': True}
        receipt = self.finish(result, self.repo, self.repo, 'P1', [[sys.executable, '-c', 'pass']])
        self.assertEqual(receipt['publication']['status'], 'merged')
        self.assertEqual(self.g('show', 'HEAD:reviewed'), 'reviewed content')
        self.settings.assert_called_once_with(self.scope.slug)

    def test_recovery_refs_are_inventoried_and_preserved(self):
        sha=self.g('rev-parse','HEAD');self.g('update-ref','refs/recovery/only-copy',sha)
        r=self.execute(True)
        self.assertEqual(r['status'],'BLOCKED');self.assertEqual(r['requires_ai'],[])
        self.assertEqual(self.g('rev-parse','refs/recovery/only-copy'),sha)
        self.assertTrue(any(b.get('ref')=='refs/recovery/only-copy' for b in r['blockers']))

    def test_native_capture_and_checkpoint_trees_are_retained_but_commits_and_other_refs_block(self):
        names=['refs/codex/turn-diffs/captures/1000000000000/feed0000-0000-4000-8000-000000000002/base',
               'refs/codex/turn-diffs/checkpoints/'+'a'*32+'/'+'b'*32+'/1000000000000/feed0000-0000-4000-8000-000000000002']
        tree=self.g('rev-parse','HEAD^{tree}')
        for name in names:self.g('update-ref',name,tree)
        result=self.execute(True)
        self.assertEqual(result['status'],'PASS')
        self.assertEqual(len(result['retained_history']),2)
        for name in names:
            self.assertEqual(self.g('rev-parse',name),tree)
            self.g('update-ref',name,self.g('rev-parse','HEAD'))
            self.assertEqual(self.execute()['status'],'BLOCKED')
            self.g('update-ref',name,tree)
        self.g('update-ref','refs/codex/turn-diffs/checkpoints/unknown',tree)
        self.assertEqual(self.execute()['status'],'BLOCKED')

    def test_history_review_must_be_canonical_and_match_exact_ref(self):
        name='refs/archive/old';sha=self.g('rev-parse','HEAD')
        self.g('update-ref',name,sha)
        folder=self.repo/'.github';folder.mkdir()
        review=folder/'git-history-review.json'
        value={'version':1,'repository':'test/repo','refs':{name:{'object':sha,'disposition':'superseded',
               'reason':'Reconciled original retained','evidence':'Reviewed historical reconciliation'}}}
        review.write_text(json.dumps(value))
        state=engine.inventory(self.repo,'test/repo',self.writer,[])
        self.assertNotIn(name,state['reviewed_history'])
        self.g('add','.github');self.g('commit','-qm','review preserved history');self.g('push','-q','origin','main')
        result=self.execute(True);self.assertEqual(result['status'],'PASS')
        self.assertEqual(self.g('rev-parse',name),sha)
        self.g('update-ref',name,self.g('rev-parse','HEAD'))
        result=self.execute(True);self.assertEqual(result['status'],'BLOCKED')
        self.assertTrue(any(x.get('ref')==name for x in result['blockers']))

    def test_history_review_cannot_authorize_live_branches_or_other_repository(self):
        folder=self.repo/'.github';folder.mkdir()
        review=folder/'git-history-review.json'
        value={'version':1,'repository':'wrong/repo','refs':{}}
        review.write_text(json.dumps(value));self.g('add','.github');self.g('commit','-qm','invalid review');self.g('push','-q','origin','main')
        with self.assertRaisesRegex(ValueError,'identity/schema'):self.execute()
        value['repository']='test/repo';value['refs']['refs/heads/main']={'object':self.g('rev-parse','HEAD'),
            'disposition':'superseded','reason':'invalid','evidence':'invalid'}
        review.write_text(json.dumps(value));self.g('commit','-qam','invalid live ref');self.g('push','-q','origin','main')
        with self.assertRaisesRegex(ValueError,'incomplete historical'):self.execute()

    def test_private_history_review_requires_exact_sqlite_record(self):
        name = 'refs/archive/old'
        revision = self.g('rev-parse', 'HEAD')
        path = '.github/git-history-review.json'
        review = {'version': 1, 'repository': 'test/repo', 'refs': {
            name: {'object': revision, 'disposition': 'archive_only',
                   'reason': 'Retained history', 'evidence': 'Reviewed original'}
        }}
        payload = json.dumps(review).encode()
        digest = hashlib.sha256(payload).digest()
        pointer = {'version': 2, 'repository': 'test/repo',
                   'revision': revision, 'sha256': digest.hex()}
        (self.repo / path).parent.mkdir()
        (self.repo / path).write_text(json.dumps(pointer))
        self.g('add', path)
        self.g('commit', '-qm', 'Pin private historical review')
        canonical = self.g('rev-parse', 'HEAD')
        database = self.root / 'private' / 'state.sqlite'
        database.parent.mkdir(mode=0o700)
        database.touch(mode=0o600)
        with contextlib.closing(sqlite3.connect(database)) as conn, conn:
            conn.execute('CREATE TABLE historical_git_record(revision, source_path, sha256, content)')
            conn.execute('INSERT INTO historical_git_record VALUES (?, ?, ?, ?)',
                         (revision, path, digest, payload))
        with patch.object(engine, 'RUNTIME_DB', database):
            retained = engine.retained_refs(self.repo, 'test/repo', canonical, {name: revision})
            self.assertEqual(retained[name]['evidence'], 'Reviewed original')
            self.assertEqual(engine.retained_refs(self.repo, 'test/repo', canonical, {name: canonical}), {})
            with contextlib.closing(sqlite3.connect(database)) as conn, conn:
                conn.execute('UPDATE historical_git_record SET content = ?', (b'{}',))
            with self.assertRaisesRegex(ValueError, 'content mismatch'):
                engine.retained_refs(self.repo, 'test/repo', canonical, {name: revision})
        with patch.object(engine, 'RUNTIME_DB', database.with_name('missing.sqlite')):
            with self.assertRaisesRegex(ValueError, 'review unavailable'):
                engine.retained_refs(self.repo, 'test/repo', canonical, {name: revision})

    def test_publisher_quarantines_require_exact_archive_only_review(self):
        repository = 'demo-org/example-counters'
        profile = patch('ai.installation.profile',return_value={'history_repository':repository})
        profile.start()
        self.addCleanup(profile.stop)
        original = self.g('rev-parse', 'HEAD')
        refs = {
            'refs/archive-quarantine/' + original[:12]: original,
            'refs/kuma-backups/publisher-quarantine-20000101': original,
        }
        folder = self.repo / '.github'
        folder.mkdir()
        review = folder / 'git-history-review.json'
        value = {
            'version': 1,
            'repository': repository,
            'refs': {
                name: {'object': original, 'disposition': 'archive_only',
                       'evidence': 'Publisher recovery review', 'reason': 'Preserve quarantine'}
                for name in refs
            },
        }
        review.write_text(json.dumps(value))
        self.g('add', '.github')
        self.g('commit', '-qm', 'Review publisher quarantine')
        published = self.g('rev-parse', 'HEAD')
        retained = engine.retained_refs(self.repo, repository, published, refs)
        self.assertEqual(set(retained), set(refs))
        changed = dict.fromkeys(refs, published)
        self.assertEqual(engine.retained_refs(self.repo, repository, published, changed), {})

        value['refs'][next(iter(refs))]['disposition'] = 'already_integrated'
        review.write_text(json.dumps(value))
        self.g('commit', '-qam', 'Reject incorrect quarantine disposition')
        with self.assertRaisesRegex(ValueError, 'incomplete historical'):
            engine.retained_refs(self.repo, repository, self.g('rev-parse', 'HEAD'), refs)

    def test_detached_frozen_history_is_not_a_purified_single_branch_repository(self):
        records=self.root/'records';records.mkdir()
        tree=self.root/'history';self.g('worktree','add','--detach',str(tree),'HEAD')
        (records/'legacy.json').write_text(json.dumps({'worktree':str(tree),'status':'merged','roadmap_prompt_id':'123456'}))
        self.writer._task_dir_for_slug=lambda slug:records
        exclude=self.repo/'.git/info/exclude'
        with exclude.open('a') as stream:stream.write('historical.db\n')
        (tree/'historical.db').write_bytes(b'preserved original')
        result=self.execute(True)
        self.assertEqual(result['status'],'BLOCKED');self.assertEqual(len(result['retained_history']),0)
        self.assertTrue((tree/'historical.db').exists());self.assertEqual(self.cleaned,[])

    def test_integrated_frozen_branch_requires_preservation_and_cleanup(self):
        self.g('branch','task/history')
        self.records['task/history']={'status':'merged','task_id':'history','roadmap_prompt_id':'123456'}
        result=self.execute()
        self.assertEqual(result['status'],'PARTIAL')
        self.assertEqual(result['actions'],[{'action':'owner_cleanup','branch':'task/history',
                                            'expected_sha':self.g('rev-parse','HEAD')}])

    def test_terminal_integrated_checkout_is_planned_for_private_archival(self):
        tree=self.root/'done';self.g('worktree','add','-qb','task/done',str(tree))
        self.records['task/done']={'status':'merged','task_id':'done'}
        result=self.execute()
        self.assertEqual(result['status'],'PARTIAL')
        self.assertTrue(any(a['action']=='archive_integrated_worktree' for a in result['actions']))
        self.assertTrue(tree.exists())

    def test_web_finalization_never_archives_or_collects_peer(self):
        import types
        tip=self.g('rev-parse','HEAD')
        tree=self.root/'target';peer=self.root/'peer'
        self.g('worktree','add','-qb','task/target',str(tree))
        self.g('worktree','add','-qb','task/peer',str(peer))
        self.records['task/target']={'status':'merged','task_id':'target','integrated_head':tip,'worktree':str(tree)}
        self.records['task/peer']={'status':'merged','task_id':'peer','integrated_head':tip,'worktree':str(peer)}
        self.writer._repo_slug=lambda repo:'test/repo'
        self.writer._git=lambda repo,*args:subprocess.run(['git','-C',str(repo),*args],text=True,capture_output=True)
        archive_calls=[];cleanup_calls=[]
        def verify(repo,slug,task_id,head,canonical):
            self.assertEqual(('test/repo','target',tip,tip),(slug,task_id,head,canonical))
            return self.records['task/target']
        def archive(repo,review_file,*,scope_guard,allow_integrated_history,task_id):
            review=json.loads(Path(review_file).read_text())
            self.assertEqual('target',task_id);self.assertEqual(str(tree),review['worktree'])
            self.assertNotIn('chat_id',review)
            archive_calls.append(review)
            self.g('worktree','remove',str(tree))
            return {'status':'archived'}
        def cleanup(slug,branch,*,expected_head,canonical_sha,scope_guard,preservation_task_id):
            self.assertEqual(('task/target','target'),(branch,preservation_task_id))
            cleanup_calls.append(branch);self.g('branch','-d',branch)
            return {'removed':['local-branch']}
        self.writer.cleanup_terminal_task=cleanup
        gc=types.SimpleNamespace(verify_integrated_web_task=verify,archive_reviewed_worktree=archive,
                                 worktree_snapshot=lambda path:{})
        with patch.object(engine.importlib,'import_module',return_value=gc):
            result=engine.finalize_web_task(self.repo,'test/repo','target',scope_guard=self.scope,writer=self.writer,prs=[])
        self.assertEqual('PASS_LOCAL',result['task_finalization']['status'])
        self.assertNotEqual('PASS',result['status'])
        self.assertEqual(1,len(archive_calls));self.assertEqual(['task/target'],cleanup_calls)
        self.assertFalse(tree.exists());self.assertTrue(peer.exists())
        self.assertEqual(tip,self.g('rev-parse','task/peer'))

    def test_superseded_cleanup_uses_terminal_owner_without_changing_status(self):
        self.g('branch','task/retired')
        self.records['task/retired']={'status':'superseded','task_id':'retired','terminal_evidence':'explicit user supersession'}
        self.writer.cleanup_terminal_task=lambda slug,branch,expected_head,canonical_sha,scope_guard:self.cleanup(slug,branch,expected_head,canonical_sha,scope_guard)
        result=self.execute(True)
        self.assertEqual(result['status'],'PASS');self.assertEqual(self.records['task/retired']['status'],'superseded')

    def test_pr_coverage_error_is_not_empty(self):
        with patch.object(engine,'run',side_effect=ValueError('PR coverage unavailable')):
            with self.assertRaises(ValueError):engine.inventory(self.repo,'test/repo',self.writer)

    def test_different_integrated_task_tips_need_exact_owner_preservation_proof(self):
        import types
        old=self.g('rev-parse','HEAD');self.g('branch','task/split')
        self.g('push','-q','origin','task/split')
        (self.repo/'later').write_text('valid later source')
        self.g('add','later');self.g('commit','-qm','later integration');new=self.g('rev-parse','HEAD')
        self.g('push','-q','origin','main');self.g('update-ref','refs/heads/task/split',new)
        self.records['task/split']={'status':'merged','integrated_head':old,'worktree':str(self.root/'absent')}
        self.writer._repo_slug=lambda repo:'test/repo'
        proof=types.SimpleNamespace(preserved_integrated_split_tips=lambda payload,local,remote,base:True)
        with patch.object(engine.importlib,'import_module',return_value=proof):
            state=engine.inventory(self.repo,'test/repo',self.writer,[])
            branch=next(b for b in state['branches'] if b['branch']=='task/split')
            self.assertEqual((branch['local_sha'],branch['remote_sha']),(new,old))
            result=engine.classify(state)
            self.assertTrue(any(a.get('branch')=='task/split' for a in result['actions']))
        for missing in [types.SimpleNamespace(),types.SimpleNamespace(preserved_integrated_split_tips=lambda *a:False)]:
            with patch.object(engine.importlib,'import_module',return_value=missing):
                result=engine.classify(engine.inventory(self.repo,'test/repo',self.writer,[]))
            self.assertTrue(any(b.get('reason')=='local and remote task tips differ' for b in result['blockers']))

    def retired_ref_review(self):
        sha=self.g('rev-parse','HEAD');self.g('checkout','-qb','task/old-retired')
        (self.repo/'retired.py').write_text('old unintegrated C2 implementation')
        self.g('add','retired.py');self.g('commit','-qm','retired source');tip=self.g('rev-parse','HEAD')
        self.g('push','-qu','origin','task/old-retired');self.g('checkout','-q','main')
        ref='refs/remotes/origin/task/old-retired'
        review=self.root/'retired-ref.json';review.write_text(json.dumps(dict(repository=str(self.repo),ref=ref,
            expected_sha=tip,replacement_commit=sha,canonical_sha=sha,chat_id='feed0000-0000-4000-8000-000000000001',
            reason='Explicitly reviewed obsolete C2 source; active standalone code already on main',
            retirement_sha256='a'*64,disposition='superseded')))
        return review,ref,tip

    def test_explicit_retired_source_can_be_bundled_before_exact_remote_retirement(self):
        import types
        review,ref,tip=self.retired_ref_review();calls=[]
        self.records['task/old-retired']={'status':'active','roadmap_prompt_id':'800010'}
        verifier=lambda repo,data,scope,**kw:calls.append((data['expected_sha'],scope,kw))
        gc=types.SimpleNamespace(verify_retired_source=verifier)
        with patch.object(engine.importlib,'import_module',return_value=gc), \
             patch.object(engine,'REF_PRESERVATION_ROOT',self.root/'preserved'), \
             patch.object(engine,'read_prs',return_value=[]):
            result=engine.archive_reviewed_ref(self.repo,review,scope_guard=self.scope)
        self.assertEqual(result['status'],'retired');self.assertGreaterEqual(len(calls),3)
        self.assertTrue(all(c[0]==tip and c[1] is self.scope for c in calls))
        self.assertTrue(any(c[2].get('branch')=='task/old-retired' for c in calls))
        self.assertEqual(self.records['task/old-retired']['status'],'active')
        self.assertTrue((Path(result['preservation'])/'commits.bundle').is_file())
        self.assertNotIn('refs/heads/task/old-retired',self.g('ls-remote','--heads','origin'))
        self.assertEqual(self.g('rev-parse','HEAD'),json.loads(review.read_text())['canonical_sha'])

    def test_retired_ref_still_refuses_missing_owner_capability_or_open_pr(self):
        import types
        review,ref,tip=self.retired_ref_review()
        with patch.object(engine.importlib,'import_module',return_value=types.SimpleNamespace()), \
             patch.object(engine,'REF_PRESERVATION_ROOT',self.root/'preserved'):
            with self.assertRaisesRegex(ValueError,'lacks explicit retired-source'):engine.archive_reviewed_ref(self.repo,review,scope_guard=self.scope)
        gc=types.SimpleNamespace(verify_retired_source=lambda *a,**k:None)
        with patch.object(engine.importlib,'import_module',return_value=gc), \
             patch.object(engine,'REF_PRESERVATION_ROOT',self.root/'preserved'), \
             patch.object(engine,'read_prs',return_value=[{'head':{'ref':'task/old-retired'}}]):
            with self.assertRaisesRegex(ValueError,'open PR'):engine.archive_reviewed_ref(self.repo,review,scope_guard=self.scope)
        self.assertEqual(self.g('rev-parse',ref),tip)
        self.assertIn('refs/heads/task/old-retired',self.g('ls-remote','--heads','origin'))
