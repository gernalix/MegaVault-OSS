"""Live scope changes and lock-scoped refusals on disposable repositories only."""
import contextlib
import io
import json
import sqlite3
import subprocess
import sys
import types
import unittest
from unittest.mock import patch

from ai import git_purity as cli, git_purify_engine as engine
from ai.git_purify_scope import WriteScope, selected_projects
from ai.project_scope import ScopeError, build_scope
from tests import test_git_purity as fixtures, test_git_purify_engine as engine_fixtures


class PurifyScopeTests(unittest.TestCase):
    def setUp(self):
        self.f=fixtures.GitPurityTests();self.f.setUp();self.addCleanup(self.f.doCleanups)
        self.db=self.f.db

    def sql(self, statement, args=()):
        with sqlite3.connect(self.db) as conn: conn.execute(statement,args)

    def test_mass_cli_exact_owner_allowlist_and_mega_first(self):
        self.f.mass_fixture()
        self.sql("INSERT INTO projects(project_id,slug,name,maintenance_status) VALUES(10,'unknown','unknown','unknown')")
        self.sql("INSERT INTO projects(project_id,slug,name,maintenance_status) VALUES(11,'unmaintained','unmaintained','not_maintained')")
        self.sql("INSERT INTO projects(project_id,slug,name,maintenance_status,archived) VALUES(12,'archive','archive','archived',1)")
        before=self.db.read_bytes()
        out=io.StringIO()
        with contextlib.redirect_stdout(out),patch('ai.git_purity.purify_project',return_value={'status':'PASS'}):
            self.assertEqual(cli.dispatch(['mv-git-purify','--db',str(self.db),'--all','--plan','--json']),0)
        plan=json.loads(out.getvalue());scope=build_scope(self.db)
        self.assertEqual(plan['phases'][0]['project_id'],9)
        self.assertEqual({p['project_id'] for p in plan['phases']},{p['project_id'] for p in scope['projects']})
        self.assertEqual(plan['scope']['repositories'],scope['repositories'])
        self.assertEqual(self.db.read_bytes(),before)
        self.sql("UPDATE projects SET maintenance_status='unknown' WHERE project_id=9")
        with patch('ai.git_purity.purify_project',return_value={'status':'PASS'}):
            self.assertNotIn(9,{p['project_id'] for p in cli.mass_plan(self.db,selected_projects(self.db)[0])['phases']})

    def test_web_finalization_explicit_repository_never_mutates_peer_or_claims_global_pass(self):
        self.f.mass_fixture()
        self.sql("INSERT INTO repositories VALUES(?,?,?,?,?,?,?,?,?)",
                 ("R3",1,str(self.f.root/"peer"),"local","H0001",
                  str(self.f.root/"peer"),"https://github.com/test/peer.git","local_worktree",0))
        selected=[p for p in selected_projects(self.db)[0] if p["project_id"]==1]
        proof={"task_id":"mine","head":"a"*40,"status":"PASS_LOCAL"}
        with patch.object(cli, "purify_project", return_value={"status":"PASS","task_finalization":proof}) as mutate:
            with self.assertRaisesRegex(ValueError,"explicit --repository-id"):
                cli.mass_apply(self.db,selected,web_task_id="mine")
            with self.assertRaisesRegex(ValueError,"outside the selected active project scope"):
                cli.mass_apply(self.db,selected,web_task_id="mine",web_repository_id="R1")
            with self.assertRaisesRegex(ValueError,"restricted to Web task mode"):
                cli.mass_apply(self.db,selected,web_repository_id="R2")
            mutate.assert_not_called()
            result=cli.mass_apply(self.db,selected,web_task_id="mine",web_repository_id="R2")
            mutate.assert_called_once()
            self.assertEqual(mutate.call_args.kwargs["repository_id"],"R2")
            self.assertEqual(mutate.call_args.kwargs["web_task_id"],"mine")
            self.assertEqual(result["status"],"PARTIAL")
            self.assertEqual(result["counts"]["clean"],0)
            self.assertEqual(result["phases"][0]["unverified_repository_ids"],["R3"])
            self.assertEqual(result["phases"][0]["repositories"][0]["task_finalization"],proof)

    def test_bulk_sync_uses_same_active_scope_without_changing_explicit_history_reads(self):
        self.f.mass_fixture()
        self.sql("UPDATE projects SET status='inactive' WHERE project_id=1")
        self.sql("INSERT INTO projects(project_id,slug,name,status,maintenance_status) VALUES(10,'unknown','unknown','active','unknown')")
        selected,_=selected_projects(self.db)
        with patch.object(cli,'sync',return_value={'deltas':[]}) as sync,contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(cli.dispatch(['mv-git-sync','--db',str(self.db),'--all','--refresh','--json']),0)
            self.assertEqual({p['project_id'] for p in sync.call_args.args[1]}, {p['project_id'] for p in selected})
            self.assertNotIn(1,{p['project_id'] for p in sync.call_args.args[1]})
            self.assertNotIn(10,{p['project_id'] for p in sync.call_args.args[1]})
            self.assertEqual(cli.dispatch(['mv-git-sync','--db',str(self.db),'--project','demo-lib','--refresh','--json']),0)
            self.assertEqual([p['project_id'] for p in sync.call_args.args[1]],[1])
        with patch.object(cli,'selected_projects',side_effect=AssertionError('offline project probes')), \
             patch.object(cli,'sync',return_value={'offline':True}),contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(cli.dispatch(['mv-git-sync','--db',str(self.db),'--all','--offline','--json']),0)

    def test_explicit_owner_policy_and_archive_refusal(self):
        self.sql("UPDATE projects SET maintenance_status='unknown' WHERE project_id=1")
        self.assertNotIn(1,{p['project_id'] for p in selected_projects(self.db)[0]})
        guard=WriteScope(self.db,1,'R1');guard() # owner permits an explicit unarchived target
        self.sql("UPDATE projects SET maintenance_status='archived',archived=1 WHERE project_id=1")
        with self.assertRaisesRegex(ScopeError,'archived'):guard()
        with self.assertRaises(ScopeError):WriteScope(self.db,1,'R1')

    def test_inactive_maintained_project_is_excluded_and_explicit_purification_refused(self):
        for status in ('inactive', 'superseded', 'obsolete', 'retired_archived', 'ARCHIVED', 'not_active', 'unknown', 'paused', ''):
            with self.subTest(status=status):
                self.sql('UPDATE projects SET status=? WHERE project_id=1', (status,))
                self.assertNotIn(1, {p['project_id'] for p in selected_projects(self.db)[0]})
                # Explicit read-only historical inspection remains possible.
                self.assertEqual(1, len(build_scope(self.db, project_ids=(1,))['projects']))
                with self.assertRaisesRegex(ScopeError, 'inactive project'):
                    WriteScope(self.db, 1, 'R1')

    def test_installed_and_active_projects_remain_selected(self):
        for status in ('ACTIVE', 'active_fedora_runtime_only', 'installed', 'installed+single_trunk'):
            with self.subTest(status=status):
                self.sql('UPDATE projects SET status=? WHERE project_id=1', (status,))
                self.assertIn(1, {p['project_id'] for p in selected_projects(self.db)[0]})
                WriteScope(self.db, 1, 'R1')()

    def test_inactivation_after_planning_blocks_explicit_and_bulk_writes(self):
        for bulk in (False, True):
            with self.subTest(bulk=bulk):
                self.sql("UPDATE projects SET status='active' WHERE project_id=1")
                guard = WriteScope(self.db, 1, 'R1', bulk=bulk)
                self.sql("UPDATE projects SET status='inactive' WHERE project_id=1")
                with self.assertRaises(ScopeError):
                    guard()

    def test_registry_host_root_origin_and_bulk_membership_change_block(self):
        for statement,args in (
            ("UPDATE repositories SET host_id='remote' WHERE repository_id='R1'",()),
            ("UPDATE repositories SET worktree_path=? WHERE repository_id='R1'",(str(self.f.root),)),
            ("UPDATE repositories SET remote_url='https://github.com/test/changed' WHERE repository_id='R1'",()),
            ("UPDATE projects SET maintenance_status='not_maintained' WHERE project_id=1",()),
        ):
            with self.subTest(statement=statement):
                before=self.db.read_bytes();guard=WriteScope(self.db,1,'R1',bulk=True)
                self.sql(statement,args)
                with self.assertRaises(ScopeError):guard()
                self.db.write_bytes(before) # disposable fixture, never a runtime DB
        guard=WriteScope(self.db,1,'R1')
        self.f.git('remote','set-url','origin','https://github.com/test/changed')
        with self.assertRaisesRegex(ScopeError,'origin unverified'):guard()

    def test_history_is_visible_without_becoming_a_purification_target(self):
        self.sql(
            "INSERT INTO repositories VALUES('OLD',1,'legacy:/retired/source',"
            "'legacy',NULL,NULL,NULL,'legacy',0)"
        )
        self.assertEqual(WriteScope(self.db, 1).repository_id, 'R1')
        with patch('ai.git_purity.purify_project', return_value={'status': 'PASS'}) as purify:
            result = cli.mass_apply(self.db, self.f.projects)
        self.assertEqual(result['status'], 'PASS')
        self.assertEqual(result['counts']['repositories'], 1)
        self.assertIn('OLD', {row['repository_id'] for row in result['scope']['repositories']})
        purify.assert_called_once()
        self.assertEqual(purify.call_args.kwargs['repository_id'], 'R1')

    def test_multi_repository_and_remote_legacy_block_without_guessing(self):
        self.sql("INSERT INTO repositories VALUES('R1b',1,'/unverified','remote','remote','/unverified','https://github.com/test/remote','remote_repository',0)")
        with self.assertRaisesRegex(ScopeError,'explicit --repository-id'):WriteScope(self.db,1)
        WriteScope(self.db,1,'R1')()
        with self.assertRaisesRegex(ScopeError,'remote/legacy'):WriteScope(self.db,1,'R1b')
        self.sql("UPDATE repositories SET remote_url=NULL WHERE repository_id='R1'")
        with self.assertRaisesRegex(ScopeError,'remote/legacy'):WriteScope(self.db,1,'R1')

    def test_modify_refusal_stops_upstream_write_inside_owner_lock(self):
        self.f.git('branch','--unset-upstream');self.f.save()
        planned=cli.plan(cli.overview(self.db,self.f.projects))
        locked=[]
        @contextlib.contextmanager
        def lock(slug):
            locked.append(True)
            try:yield
            finally:locked.pop()
        self.f.writer.RepoLock=lock
        real=build_scope
        def refused(*args,**kwargs):
            if kwargs.get('operation')=='modify':
                self.assertTrue(locked)
                raise ScopeError('modify denied')
            return real(*args,**kwargs)
        with patch('ai.git_purify_scope.build_scope',side_effect=refused),patch('ai.git_purity.gh_api',self.f.api):
            with self.assertRaisesRegex(ScopeError,'modify denied'):
                cli.apply_safe(self.db,self.f.projects,planned,refresh_after=False)
        self.assertNotEqual(self.f.git('for-each-ref','--format=%(upstream)','refs/heads/main'),'refs/remotes/origin/main')

    def test_duplicate_repository_identity_on_same_host_root_is_ambiguous(self):
        self.sql("INSERT INTO repositories VALUES('alias',2,?, 'local','H0001',?, 'https://github.com/test/demo_lib','local_worktree',1)", (str(self.f.repo),str(self.f.repo)))
        with self.assertRaisesRegex(ScopeError,'ambiguous repository IDs'):WriteScope(self.db,1,'R1')

    def test_delegation_fails_closed_on_old_owner(self):
        guard=WriteScope(self.db,1,'R1');called=[]
        def old_owner():called.append(True)
        with self.assertRaisesRegex(ScopeError,'under its lock'):guard.delegate(old_owner)
        self.assertFalse(called)

    def test_terminal_cleanup_accepts_bound_linked_worktree_only(self):
        linked = self.f.root / 'linked'
        other_linked = self.f.root / 'other-linked'
        clone = self.f.root / 'independent'
        self.f.git('worktree', 'add', '-b', 'linked', str(linked), 'HEAD')
        self.f.git('worktree', 'add', '-b', 'other-linked', str(other_linked), 'HEAD')
        subprocess.run(
            ['git', 'clone', '--quiet', str(self.f.repo), str(clone)],
            check=True, capture_output=True, timeout=30,
        )
        subprocess.run(
            ['git', '-C', str(clone), 'remote', 'set-url', 'origin', 'https://github.com/test/demo_lib'],
            check=True, capture_output=True, timeout=30,
        )
        guard = WriteScope(self.db, 1, 'R1')

        def cleanup(path, *, scope_guard):
            scope_guard()
            scope_guard(path, 'test/demo_lib')
            return True

        self.assertTrue(guard.delegate_terminal_cleanup(cleanup, linked, linked))
        with self.assertRaisesRegex(ScopeError, 'root differs'):
            guard.delegate(cleanup, linked)
        with self.assertRaisesRegex(ScopeError, 'identity changed'):
            guard.delegate_terminal_cleanup(cleanup, linked, other_linked)
        with self.assertRaisesRegex(ScopeError, 'requires a linked worktree'):
            guard.delegate_terminal_cleanup(cleanup, clone, clone)
        self.sql("UPDATE projects SET status='inactive' WHERE project_id=1")
        with self.assertRaisesRegex(ScopeError, 'inactive'):
            guard.delegate_terminal_cleanup(cleanup, linked, linked)

    def test_retired_review_requires_owner_capability_and_passes_live_scope(self):
        review=self.f.root/'review.json';chat='feed0000-0000-4000-8000-000000000001'
        review.write_text(json.dumps({'worktree':str(self.f.root/'old-checkout'),
                                    'chat_id':chat,'retirement_sha256':'a'*64}))
        self.f.writer._repo_slug=lambda repo:'test/demo_lib'
        self.f.writer._task_dir_for_slug=lambda slug:self.f.root/'no-native-owners'
        calls=[]
        def old(repo,review,*,scope_guard,allow_reviewed_terminal_history=False):calls.append(True)
        gc=types.SimpleNamespace(archive_reviewed_worktree=old)
        with patch.dict(sys.modules,{'repo_gc':gc}):
            with self.assertRaisesRegex(ValueError,'retired-history review capability'):
                cli.purify_project(self.db,self.f.projects,apply=True,archive_reviews=[review],archive_chat_id=chat)
        self.assertFalse(calls)
        def current(repo,review,*,scope_guard,allow_reviewed_terminal_history=False,allow_reviewed_retired_history=False):
            scope_guard(repo,'test/demo_lib');calls.append(allow_reviewed_retired_history)
            return {'status':'archived'}
        gc.archive_reviewed_worktree=current
        with patch.dict(sys.modules,{'repo_gc':gc}),patch.object(cli,'sync',return_value={}),patch.object(cli,'overview',return_value=[{'purificato':1,'checked_at':'now','stale':False,'coverage':'complete'}]):
            result=cli.purify_project(self.db,self.f.projects,apply=True,archive_reviews=[review],archive_chat_id=chat)
        self.assertEqual(calls,[True]);self.assertEqual(result['archives'],[{'status':'archived'}])


class EngineScopeRefusalTests(unittest.TestCase):
    def test_denied_modify_prevents_even_object_fetch_and_cleanup(self):
        f=engine_fixtures.EngineTests();f.setUp();self.addCleanup(f.doCleanups)
        f.advance();before=f.g('rev-parse','HEAD');locked=[]
        @contextlib.contextmanager
        def lock(slug):
            locked.append(True)
            try:yield
            finally:locked.pop()
        f.writer.RepoLock=lock
        def denied(*args):
            self.assertTrue(locked)
            raise ScopeError('modify refused')
        with patch.object(engine,'git',wraps=engine.git) as observed:
            with self.assertRaisesRegex(ScopeError,'modify refused'):
                engine.execute(f.repo,'test/repo',apply=True,writer=f.writer,prs=[],scope_guard=denied)
        self.assertFalse(observed.call_args_list)
        self.assertEqual(f.g('rev-parse','HEAD'),before);self.assertFalse(f.cleaned)
        with self.assertRaisesRegex(ValueError,'scope_guard required'):
            engine.execute(f.repo,'test/repo',apply=True,writer=f.writer,prs=[])
