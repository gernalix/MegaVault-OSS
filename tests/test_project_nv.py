import base64
import concurrent.futures
import io
from pathlib import Path
import tempfile
from unittest.mock import patch
import unittest
from ai.project_nv import parse_nv, banner
from ai import git_purity as cli, git_purity_store as store
import test_git_purity as fixture


class NVFormatTests(unittest.TestCase):
    def test_exact_format(self):
        self.assertEqual(parse_nv(b'23\n'),23)
        for raw in (b'0\n',b'01\n',b'2',b'2\r\n',b' 2\n',b'2\n\n',b'-1\n',b'NV 2\n',b'9223372036854775808\n'):
            with self.subTest(raw=raw),self.assertRaises(ValueError):parse_nv(raw)

    def test_compare_status_api_does_not_paginate(self):
        from ai import git_observe
        endpoint='repos/test/repo/compare/old...new?per_page=1'
        with patch.object(git_observe,'run',return_value=(0,'{"status":"ahead"}','')) as call:
            self.assertEqual(git_observe.gh_api(endpoint,paginate=False),{'status':'ahead'})
            call.assert_called_once_with(['gh','api',endpoint])
        with patch.object(git_observe,'run',return_value=(0,'[{"status":"ahead"}]','')) as call:
            self.assertEqual(git_observe.gh_api('repos/test/repo'),{'status':'ahead'})
            call.assert_called_once_with(['gh','api','repos/test/repo','--paginate','--slurp'])

    def test_display_contract(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);(root/'NV.txt').write_bytes(b'2\n')
            pipe=io.StringIO();banner(root,[],pipe);self.assertEqual(pipe.getvalue(),'')
            human=io.StringIO();human.isatty=lambda:True
            banner(root,['--json'],human);self.assertEqual(human.getvalue(),'')
            banner(root,[],human);self.assertEqual(human.getvalue(),'NV 2\n')
            (root/'version.txt').write_text('2')
            human.seek(0);human.truncate();banner(root,[],human)
            self.assertIn('inconsistent',human.getvalue())

    def test_json_dispatch_without_json_flag_remains_valid(self):
        import contextlib
        import json
        import megavault
        out=io.StringIO();err=io.StringIO()
        out.isatty=lambda:True;err.isatty=lambda:True
        def machine_dispatch(*args,**kwargs):
            print('{"status":"PASS"}')
            return 0
        with tempfile.TemporaryDirectory() as td, \
             contextlib.redirect_stdout(out),contextlib.redirect_stderr(err), \
             patch.object(megavault,'ROOT',Path(td)), \
             patch.object(megavault,'_dispatch_git_purity',return_value=None), \
             patch.object(megavault,'_dispatch_prompt',return_value=None), \
             patch.object(megavault,'_dispatch_capsules',side_effect=machine_dispatch):
            (Path(td)/'NV.txt').write_bytes(b'2\n')
            self.assertEqual(megavault.main(['capsule-index']),0)
        self.assertEqual(json.loads(out.getvalue()),{'status':'PASS'})
        self.assertEqual(err.getvalue(),'NV 2\n')


class NVRegistryTests(unittest.TestCase):
    setUp = fixture.GitPurityTests.setUp
    def test_legacy_scan_between_publication_and_adoption_preserves_receipt(self):
        before=self.db.read_bytes()
        with patch('ai.git_purity.gh_api') as api:
            self.assertEqual(cli.reconcile_version(self.db,self.row,'a'*40),1)
            api.assert_not_called()
        self.assertEqual(self.db.read_bytes(),before)
        self.assertEqual(store.version_event(self.db,1,'a'*40,'published',1,True),1)
        self.assertTrue(self.registry.show('P1')['verification']['VALID'])

    def test_adoption_release_retry_concurrency_and_pn_preservation(self):
        self.assertEqual(store.version_event(self.db,1,self.sha,'published',1,True),1)
        with store.connect(self.db,True) as c:
            self.assertEqual(c.execute('SELECT git_version_source FROM projects WHERE project_id=1').fetchone()[0],'NV.txt')
        # Ordinary published commits cannot create a new release number.
        before=self.db.read_bytes()
        self.assertEqual(store.version_event(self.db,1,'a'*40,'published',1),1)
        self.assertEqual(self.db.read_bytes(),before)
        with concurrent.futures.ThreadPoolExecutor(max_workers=5) as pool:
            result=list(pool.map(lambda _:store.version_event(self.db,1,'b'*40,'published',2),range(8)))
        self.assertEqual(set(result),{2})
        self.assertEqual(store.version_event(self.db,1,self.sha,'published',1),1)
        with store.connect(self.db,True) as c:
            self.assertEqual(c.execute('SELECT versione FROM projects WHERE project_id=1').fetchone()[0],2)
            self.assertEqual(c.execute('SELECT count(*) FROM git_version_events WHERE project_id=1 AND version=2').fetchone()[0],1)
            self.assertEqual(c.execute('PRAGMA integrity_check').fetchone()[0],'ok')
            self.assertIsNone(c.execute('PRAGMA foreign_key_check').fetchone())
        self.assertTrue(self.registry.show('P1')['verification']['VALID'])
        for sha,nv in (('b'*40,3),('c'*40,1),('d'*40,4),('e'*40,None)):
            with self.assertRaises(ValueError):store.version_event(self.db,1,sha,'published',nv)

    def test_remote_receipt_and_crash_recovery(self):
        def api(endpoint):
            if '/contents/NV.txt?' in endpoint:return {'encoding':'base64','type':'file','content':base64.b64encode(b'1\n').decode()}
            if '/contents?' in endpoint:return [{'name':'NV.txt'}]
            if '/branches/' in endpoint:return {'commit':{'sha':self.sha}}
            return {'default_branch':'main'}
        with patch('ai.git_purity.gh_api',side_effect=api):
            # Publication exists before registry adoption: repeat recovers without bump.
            self.assertEqual(cli.verify_integrated_version(self.db,1,self.sha,True),1)
            self.assertEqual(cli.verify_integrated_version(self.db,1,self.sha,True),1)
            with self.assertRaisesRegex(ValueError,'not current'):cli.verify_integrated_version(self.db,1,'f'*40)
        with patch('ai.git_purity.gh_api',return_value=None):
            with self.assertRaises(ValueError):cli.verify_integrated_version(self.db,1,self.sha)

    def test_nv_ancestry_uses_single_page_and_fails_closed(self):
        store.version_event(self.db,1,self.sha,'published',1,True)
        next_sha='b'*40
        before=self.db.read_bytes()
        calls=[]
        response=[None]
        def api(endpoint, **options):
            if '/compare/' in endpoint:
                calls.append((endpoint,options))
                return response[0]
            if '/contents/NV.txt?' in endpoint:
                return {'encoding':'base64','type':'file','content':base64.b64encode(b'1\n').decode()}
            if '/contents?' in endpoint:return [{'name':'NV.txt'}]
            if '/branches/' in endpoint:return {'commit':{'sha':next_sha}}
            return {'default_branch':'main'}
        for result in (None,{'status':'behind'},{'status':'diverged'}):
            response[0]=result
            with patch('ai.git_purity.gh_api',side_effect=api):
                with self.assertRaisesRegex(ValueError,'comparison unavailable' if result is None else 'not a verified fast-forward'):
                    cli.verify_integrated_version(self.db,1,next_sha)
            self.assertEqual(self.db.read_bytes(),before)
        response[0]={'status':'ahead'}
        with patch('ai.git_purity.gh_api',side_effect=api):
            self.assertEqual(cli.verify_integrated_version(self.db,1,next_sha),1)
        self.assertEqual(len(calls),4)
        self.assertTrue(all(endpoint.endswith('?per_page=1') and options=={'paginate':False}
                            for endpoint,options in calls))

    def test_version_receipt_selects_h0001_source_without_mutating_runtime_identity(self):
        with store.writer(self.db) as c:
            c.execute("insert into hosts values('H0002','demo-host')")
            c.execute(
                "insert into repositories(repository_id,project_id,location,kind,host_id,worktree_path,remote_url,repository_kind,canonical) values('R2',1,'/fixture/services/demo','git','H0002','/fixture/services/demo','https://github.com/test/demo_lib','git',1)"
            )
        def api(endpoint):
            if '/contents/NV.txt?' in endpoint:return {'encoding':'base64','type':'file','content':base64.b64encode(b'1\n').decode()}
            if '/contents?' in endpoint:return [{'name':'NV.txt'}]
            if '/branches/' in endpoint:return {'commit':{'sha':self.sha}}
            return {'default_branch':'main'}
        with patch('ai.git_purity.gh_api',side_effect=api):
            self.assertEqual(cli.verify_integrated_version(self.db,1,self.sha,True),1)
        with store.connect(self.db,True) as c:
            self.assertEqual(
                ('H0002','/fixture/services/demo',1),
                tuple(c.execute("select host_id,worktree_path,canonical from repositories where repository_id='R2'").fetchone()),
            )

    def test_legacy_adoption_refused(self):
        with store.writer(self.db) as c:c.execute("UPDATE projects SET git_version_source='version.txt' WHERE project_id=1")
        with self.assertRaisesRegex(ValueError,'consumer verification'):store.version_event(self.db,1,self.sha,'published',1,True)

    def legacy_app(self):
        slug = 'demo-org/demoapp'
        rows = [dict(repository=slug,source_path=path,required_text=text)
                for path, text in (('app/build.gradle.kts', 'versionCode = appVersion'),
                                   ('app/src/Example.kt', 'BuildConfig.NV.toString()'),
                                   ('tools/verify.py', 'repo_root / "NV.txt"'))]
        self.enterContext(patch('ai.installation.profile',return_value={'legacy_repository':slug}))
        self.enterContext(patch('ai.installation.local_rows',return_value=rows))

    def test_published_application_consumer_cutover_preserves_number_and_history(self):
        self.legacy_app()
        with store.writer(self.db) as c:
            c.execute("UPDATE projects SET git_version_source='version.txt',versione=65 WHERE project_id=1")
            c.execute("UPDATE repositories SET remote_url='https://github.com/demo-org/DemoApp' WHERE project_id=1")
        def api(endpoint):
            if '/contents/NV.txt?' in endpoint:
                text='65\n'
            elif '/contents?' in endpoint:return [{'name':'NV.txt'}]
            elif '/contents/app/build.gradle.kts?' in endpoint:
                text='rootProject.file("NV.txt") versionCode = appVersion versionName = appVersion.toString() "NV", appVersion.toString()'
            elif '/contents/app/src/' in endpoint:text='BuildConfig.NV.toString()'
            elif '/contents/tools/' in endpoint:text='repo_root / "NV.txt"'
            elif '/contents/' in endpoint:text='rootProject.file("NV.txt")'
            elif '/branches/' in endpoint:return {'commit':{'sha':self.sha}}
            else:return {'default_branch':'main'}
            return {'type':'file','encoding':'base64','content':base64.b64encode(text.encode()).decode()}
        with patch('ai.git_purity.gh_api',side_effect=api):
            self.assertEqual(cli.verify_integrated_version(self.db,1,self.sha,True),65)
        with store.connect(self.db,True) as c:
            self.assertEqual(tuple(c.execute('SELECT versione,git_version_source FROM projects WHERE project_id=1').fetchone()),(65,'NV.txt'))
            self.assertEqual(c.execute('SELECT count(*) FROM git_version_events WHERE project_id=1').fetchone()[0],1)

    def test_application_consumer_proof_fails_closed(self):
        self.legacy_app()
        for key,nv,old in [('test/other',65,65),('demo-org/demoapp',66,65)]:
            with self.assertRaises(ValueError):cli.verify_legacy_nv_consumers(key,self.sha,nv,old)
        for text in ['rootProject.file("version.txt")','rootProject.file("NV.txt")']:
            data={'type':'file','encoding':'base64','content':base64.b64encode(text.encode()).decode()}
            with patch('ai.git_purity.gh_api',return_value=data):
                with self.assertRaisesRegex(ValueError,'not migrated'):cli.verify_legacy_nv_consumers('demo-org/demoapp',self.sha,65,65)
        with patch('ai.git_purity.gh_api',return_value=None):
            with self.assertRaisesRegex(ValueError,'unavailable'):cli.verify_legacy_nv_consumers('demo-org/demoapp',self.sha,65,65)

    def test_stale_scan_defers_without_weakening_publication_gate(self):
        store.version_event(self.db,1,self.sha,'published',1,True)
        with store.connect(self.db,True) as c:
            row=dict(c.execute('SELECT * FROM repositories WHERE project_id=1 AND canonical=1').fetchone())
        before=self.db.read_bytes()
        def api(endpoint):
            if '/branches/' in endpoint:return {'commit':{'sha':'b'*40}}
            return {'default_branch':'main'}
        with patch('ai.git_purity.gh_api',side_effect=api):
            with self.assertRaises(cli.PublishedHeadChanged):cli.verify_integrated_version(self.db,1,'a'*40)
            self.assertIsNone(cli.reconcile_version(self.db,row,'a'*40))
        self.assertEqual(self.db.read_bytes(),before)
        # Missing access is still a failure, rather than a stale-head deferral.
        with patch('ai.git_purity.gh_api',side_effect=[{'default_branch':'main'},None]):
            with self.assertRaisesRegex(ValueError,'branch unverified'):cli.reconcile_version(self.db,row,'a'*40)

    def test_source_collision_and_inventory_failure(self):
        data={'encoding':'base64','type':'file','content':base64.b64encode(b'1\n').decode()}
        for root in ([{'name':'NV.txt'},{'name':'version.txt'}],None):
            with patch('ai.git_purity.gh_api',side_effect=[data,root]),self.assertRaises(ValueError):cli.published_nv('test/repo',self.sha)

if __name__=='__main__':unittest.main()
