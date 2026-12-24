import copy
from datetime import datetime, timezone, timedelta
import json
from pathlib import Path
import sqlite3
import subprocess
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from unittest.mock import patch

from ai import git_actions as a
from ai import git_actions_collect as collect


def snapshot(status='completed', conclusion='failure'):
    return {'repo':{'id':11,'full_name':'owner/one','html_url':'https://github.com/owner/one','archived':False,'private':True,'default_branch':'main'},
        'observed_at':a.now(),'workflow_files':[], 'coverage_errors':[], 'protection':{'error':'forbidden','http':'403'}, 'rulesets':[],
        'workflows':[{'id':20,'name':'CI','state':'active','html_url':'https://github.com/owner/one/actions/workflows/ci.yml'}],
        'latest_runs':[{'id':30,'workflow_id':20,'name':'CI','status':status,'conclusion':conclusion,'head_sha':'a'*40,'html_url':'https://github.com/owner/one/actions/runs/30'}],
        'active_runs':[], 'pr_runs':[], 'jobs':[{'id':40,'run_id':30,'name':'test','status':status,'conclusion':conclusion,'html_url':'https://github.com/owner/one/actions/runs/30/job/40'}],
        'checks':[{'id':40,'name':'test','status':status,'conclusion':conclusion,'head_sha':'a'*40,'html_url':'https://github.com/owner/one/actions/runs/30/job/40','app':{'id':1}}],
        'prs':[{'id':50,'number':1,'head_sha':'a'*40,'html_url':'https://github.com/owner/one/pull/1','draft':False}],
        'commit_statuses':[], 'credit_evidence':[{'check_id':40,'sha':'a'*40,'url':'https://github.com/owner/one/actions/runs/30/job/40','annotation_api':'https://api.github.com/repos/owner/one/check-runs/40/annotations'}]}


class GitActionsTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.path=Path(self.tmp.name)/'test.sqlite'
        with sqlite3.connect(self.path) as c:
            c.executescript('''CREATE TABLE projects(project_id INTEGER PRIMARY KEY,slug TEXT);
              CREATE TABLE repositories(repository_id TEXT PRIMARY KEY,project_id INTEGER REFERENCES projects,location TEXT,remote_url TEXT,worktree_path TEXT);
              CREATE TABLE hosts(host_id TEXT PRIMARY KEY);
              CREATE TABLE command_runs(run_id INTEGER PRIMARY KEY);
              CREATE TABLE prompt_codex(id INTEGER PRIMARY KEY,body TEXT);
              CREATE TABLE codex_chats(chat_id TEXT PRIMARY KEY);
              CREATE TABLE prompt_codex_chats(prompt_id INTEGER REFERENCES prompt_codex,chat_id TEXT REFERENCES codex_chats,PRIMARY KEY(prompt_id,chat_id));
              INSERT INTO projects VALUES(1,'one'),(2,'empty');
              INSERT INTO repositories VALUES('R1',1,'https://github.com/owner/one',NULL,NULL);
              INSERT INTO prompt_codex VALUES(244,'immutable');
              INSERT INTO codex_chats VALUES('face0000-0000-4000-8000-000000000001');
              INSERT INTO prompt_codex_chats VALUES(244,'face0000-0000-4000-8000-000000000001');
              INSERT INTO hosts VALUES('H0001');''')
        self.migration=a.migrate(self.path)

    def put(self, s):
        return a.import_snapshot(self.path,s,{'R1':{'project_id':1}})

    def evidence(self):
        return {'evidence_key':'test-evidence','repo_id':11,'check_id':40,'prompt_id':244,'chat_id':'face0000-0000-4000-8000-000000000001',
            'repository_id':'R1','host_id':'H0001','head_sha':'a'*40,'result':'PASS_LOCAL','evidence_uri':'/private/evidence.txt','details':{'command':['python3','-m','unittest'],'exit_code':0}}

    def test_backup_migration_repeat_preserves_registry(self):
        self.assertTrue(self.migration['migrated'])
        self.assertEqual(Path(self.migration['backup']).stat().st_mode & 0o777,0o600)
        self.assertEqual(a.migrate(self.path),{'migrated':False,'backup':None})
        with a.connect(self.path,True) as c:
            self.assertEqual(c.execute('select body from prompt_codex').fetchone()[0],'immutable')
            self.assertEqual(c.execute('pragma foreign_key_check').fetchall(),[])

    def test_terminal_failure_is_recovery_pending_and_billing_has_evidence(self):
        self.assertEqual(self.put(snapshot())['status'],'pending')
        report=a.overview(self.path,credit_only=True)
        check=next(x for x in report['actions'] if x['kind']=='check')
        self.assertEqual((check['status'],check['conclusion']),('completed','failure'))
        self.assertEqual(check['cause'],'billing_credit_limit')
        self.assertTrue(check['evidence_url'])
        self.assertEqual(report['repositories'][0]['metadata']['protection_coverage'],'unknown')
        self.assertEqual(a.overview(self.path,project_id=2)['repositories'],[])

    def test_running_pending_failed_unknown_precedence_and_expiry(self):
        self.put(snapshot('in_progress',None))
        self.assertEqual(a.overview(self.path)['projects'][0]['git_actions_status'],'running')
        self.put(snapshot('queued',None))
        self.assertEqual(a.overview(self.path)['projects'][0]['git_actions_status'],'pending')
        self.put(snapshot('completed','success'))
        self.assertEqual(a.overview(self.path)['projects'][0]['git_actions_status'],'none')
        with a.writer(self.path) as c:
            c.execute("UPDATE git_actions_repositories SET observed_at=?",((datetime.now(timezone.utc)-timedelta(hours=25)).isoformat(),))
        report=a.overview(self.path)
        self.assertEqual(report['projects'][0]['git_actions_status'],'unknown')
        self.assertEqual(report['projects'][1]['git_actions_status'],'unknown')
        self.assertEqual(report['repositories'][0]['effective_status'],'unknown')

    def test_missing_coverage_never_none_and_no_false_billing(self):
        s=snapshot();s['credit_evidence']=[]
        self.put(s)
        self.assertEqual(a.overview(self.path,credit_only=True)['actions'],[])
        self.assertEqual(a.overview(self.path,kind='check')['actions'][0]['cause'],'cause_unverified')
        s=snapshot('completed','success');s['coverage_errors']=[{'error':'403'}]
        self.assertEqual(self.put(s)['status'],'unknown')

    def test_inaccessible_remote_preserves_last_billing_evidence(self):
        self.put(snapshot())
        s=snapshot();s.update(workflows={'error':'403'},prs={'error':'403'},checks=[],jobs=[],latest_runs=[],coverage_errors=[{'error':'403'}])
        self.assertEqual(self.put(s)['status'],'unknown')
        report=a.overview(self.path,credit_only=True,conclusion='failure')
        self.assertTrue(report['actions'])
        self.assertEqual(report['repositories'][0]['coverage'],'partial')

    def test_observation_retry_dedup_and_regression_rollback(self):
        s=snapshot();self.put(s);self.put(s)
        with a.connect(self.path,True) as c:
            self.assertEqual(c.execute('SELECT count(*) FROM git_actions').fetchone()[0],4)
            self.assertEqual(c.execute('SELECT count(*) FROM git_actions_pr_checks').fetchone()[0],1)
        s['observed_at']=(datetime.now(timezone.utc)-timedelta(days=1)).isoformat()
        with self.assertRaisesRegex(ValueError,'regression'):self.put(s)

    def test_fk_bad_binding_rolls_back_and_local_result_does_not_pass_check(self):
        self.put(snapshot());v=self.evidence();v['chat_id']='unbound'
        with self.assertRaises(sqlite3.IntegrityError):a.local_result(self.path,v)
        v=self.evidence();a.local_result(self.path,v)
        self.assertTrue(a.local_result(self.path,v)['idempotent'])
        check=a.overview(self.path,kind='check')['actions'][0]
        self.assertEqual(check['conclusion'],'failure');self.assertTrue(check['credit_blocked'])
        self.assertEqual(check['local_results'][0]['result'],'PASS_LOCAL')
        v['result']='FAIL_LOCAL'
        with self.assertRaisesRegex(ValueError,'conflict'):a.local_result(self.path,v)

    def test_snapshot_retention_keeps_evidence_and_parents(self):
        self.put(snapshot());a.local_result(self.path,self.evidence())
        s=snapshot('completed','success');s['checks']=[];s['jobs']=[];s['latest_runs']=[];s['workflows']=[];s['prs']=[]
        self.put(s)
        with a.connect(self.path,True) as c:
            self.assertEqual(c.execute('pragma foreign_key_check').fetchall(),[])
            self.assertEqual(c.execute('select count(*) from git_actions_local_results').fetchone()[0],1)
            self.assertEqual(c.execute("select recovery_required from git_actions where kind='check'").fetchone()[0],0)

    def test_latest_success_supersedes_old_failed_check(self):
        s=snapshot();s['latest_runs']=[];s['jobs']=[]
        newer=dict(s['checks'][0],id=41,conclusion='success');s['checks'].append(newer)
        self.assertEqual(self.put(s)['status'],'none')
        self.assertEqual(a.overview(self.path,credit_only=True)['actions'],[])

    def test_distinct_workflow_checks_with_same_name_preserve_billing_evidence(self):
        s = snapshot()
        s['workflows'].append({'id':21, 'name':'Roadmap integrity',
                               'state':'active',
                               'html_url':'https://github.com/owner/one/actions/workflows/integrity.yml'})
        s['latest_runs'].append({'id':31, 'workflow_id':21, 'name':'Roadmap integrity',
                                 'status':'completed', 'conclusion':'success',
                                 'head_sha':'a'*40,
                                 'html_url':'https://github.com/owner/one/actions/runs/31'})
        s['jobs'].append({'id':41, 'run_id':31, 'name':'test',
                          'status':'completed', 'conclusion':'success',
                          'html_url':'https://github.com/owner/one/actions/runs/31/job/41'})
        s['checks'].append({'id':41, 'name':'test', 'status':'completed',
                            'conclusion':'success', 'head_sha':'a'*40,
                            'html_url':'https://github.com/owner/one/actions/runs/31/job/41',
                            'app':{'id':1}})
        self.put(s)
        with a.connect(self.path, True) as c:
            rows = {(kind,github_id): (credit, cause, parent_id) for kind,github_id,credit,cause,parent_id in
                    c.execute('SELECT kind,github_id,credit_blocked,cause,parent_id FROM git_actions')}
        self.assertEqual(rows['check',40][0:2],(1,'billing_credit_limit'))
        self.assertEqual(rows['run',30][0:2],(1,'billing_credit_limit'))
        self.assertEqual(rows['check',41][0],0)
        self.assertEqual(rows['run',31][0],0)
        self.assertEqual(rows['check',40][2],30)
        self.assertEqual(rows['check',41][2],31)

    def test_unregistered_remote_is_preserved_without_fake_project(self):
        a.import_snapshot(self.path,snapshot(),{})
        self.assertIsNone(a.overview(self.path)['repositories'][0]['project_id'])

    def test_parent_fk_rejects_orphan(self):
        self.put(snapshot())
        with self.assertRaises(sqlite3.IntegrityError),a.writer(self.path) as c:
            c.execute("UPDATE git_actions SET parent_id=999 WHERE kind='job'")

    def test_http_private_data_requires_real_signature_in_test_server(self):
        from tools.telegram_command_webapp import Server
        from tests.test_telegram_command_webapp import signed
        self.put(snapshot())
        server=Server(('127.0.0.1',0),db_path=self.path,bot_token='test-token',allowed_user_id=111,public_origin='https://example.test')
        thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
        try:
            url=f'http://127.0.0.1:{server.server_port}/api/git-actions'
            with self.assertRaises(urllib.error.HTTPError) as error:urllib.request.urlopen(url)
            self.assertEqual(error.exception.code,401)
            req=urllib.request.Request(url,headers={'Authorization':'tma '+signed('test-token',111,int(time.time()))})
            with urllib.request.urlopen(req) as response:body=json.load(response)
            self.assertEqual(body['repositories'][0]['repo'],'owner/one')
            self.assertTrue(body['actions'])
        finally:
            server.shutdown();server.server_close();thread.join()

    def test_incremental_terminal_fingerprint_skips_jobs_and_annotations(self):
        repo=snapshot()['repo'];s=snapshot('completed','success');s['checks']=[];s['jobs']=[];s['credit_evidence']=[]
        s['workflow_files']=[];s['prs']=[]
        def gh(path):
            if '/contents/' in path:return []
            if '/actions/workflows/20/runs?' in path:return {'workflow_runs':s['latest_runs']}
            if '/actions/workflows?' in path:return {'workflows':s['workflows']}
            if '/actions/runs?' in path:return {'workflow_runs':[]}
            if '/pulls?' in path or '/rulesets?' in path:return []
            if '/protection' in path:return {'error':'forbidden','http':'403'}
            if '/check-runs?' in path:return {'check_runs':[]}
            if '/statuses?' in path:return []
            raise AssertionError('unexpected detail fetch '+path)
        previous=dict(s,snapshot_token=collect.snapshot_token(s))
        with patch.object(collect,'api',side_effect=gh):
            result=collect.collect(repo,previous)
        self.assertEqual(result['delta'],'terminal_fingerprint_unchanged')

    def test_readonly_list_never_contacts_github(self):
        self.put(snapshot())
        with patch.object(subprocess,'run',side_effect=AssertionError('network')):
            self.assertTrue(a.overview(self.path)['actions'])

    def test_readonly_worktree_cli_uses_explicit_runtime_database(self):
        self.put(snapshot())
        script=Path(__file__).resolve().parents[1]/'tools/git_actions_overview.py'
        p=subprocess.run(['python3',str(script),'--db',str(self.path),'--credit-only','--kind','check','--conclusion','failure'],capture_output=True,text=True,check=True)
        self.assertEqual(json.loads(p.stdout)['actions'][0]['cause'],'billing_credit_limit')

    def test_explicit_maintenance_cli_preserves_migration_and_query_commands(self):
        self.put(snapshot())
        script=Path(__file__).resolve().parents[1]/'tools/git_actions.py'
        p=subprocess.run(['python3',str(script),'--db',str(self.path),'migrate'],capture_output=True,text=True,check=True)
        self.assertEqual(json.loads(p.stdout),{'migrated':False,'backup':None})
        p=subprocess.run(['python3',str(script),'--db',str(self.path),'list','--repo','owner/one','--credit-only'],capture_output=True,text=True,check=True)
        self.assertEqual(json.loads(p.stdout)['repositories'][0]['repo'],'owner/one')

    def test_inventory_loss_invalidates_certainty_without_dropping_evidence(self):
        self.put(snapshot())
        newer=snapshot('completed','success');newer['repo']=dict(newer['repo'],id=12,full_name='owner/two')
        def api(path):
            if path=='rate_limit':return {'resources':{'core':{'remaining':1000}}}
            if path=='user':return {'login':'owner'}
            if path.startswith('user/repos?'):return [newer['repo']]
            raise AssertionError(path)
        with patch.object(collect,'api',side_effect=api),patch.object(collect,'collect',return_value=newer):
            collect.refresh(self.path,limit=1)
        report=a.overview(self.path,repo='owner/one',credit_only=True)
        self.assertEqual(report['repositories'][0]['effective_status'],'unknown')
        self.assertTrue(report['actions'])

    def test_ui_filter_repo_project_kind_credit(self):
        script=Path(__file__).resolve().parents[1]/'tools/telegram_command_webapp_static/actions.js'
        code='const {selectActions}=require(process.argv[1]);process.stdout.write(JSON.stringify(selectActions({repositories:[{repo_id:1,repo:"o/r",project_id:23,effective_status:"pending"},{repo_id:2,repo:"o/s",project_id:24,effective_status:"none"}],actions:[{repo_id:1,kind:"check",credit_blocked:1},{repo_id:2,kind:"workflow",credit_blocked:0}]},{repo:"o/",project:"23",status:"pending",kind:"check",credit:true})));'
        value=json.loads(subprocess.run(['node','-e',code,str(script)],capture_output=True,text=True,check=True).stdout)
        self.assertEqual(len(value['repos']),1);self.assertEqual(len(value['actions']),1)


if __name__=='__main__':unittest.main()
