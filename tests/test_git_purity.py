import sys
import contextlib
import types
import concurrent.futures
from datetime import datetime,timezone,timedelta
import io
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import tempfile
import unittest
from unittest.mock import patch
from ai import git_purity_store as s
from ai import git_purity as cli
from ai.git_observe import collect_repository,observation,import_historical,statuses
from ai.git_trace import _spool_count,drain_spool,sanitized_command,state,wrap,ingest
from ai.git_cloud import reconcile
from ai.prompt_codex import Registry

class GitPurityTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name);self.db=self.root/'vault.sqlite';self.repo=self.root/'demo_lib'
        subprocess.run(['/usr/bin/git','init','-q','-b','main',str(self.repo)],check=True)
        def git(*args):return subprocess.check_output(['/usr/bin/git','-C',str(self.repo),*args],text=True).strip()
        self.git=git
        git('config','user.email','test@localhost');git('config','user.name','Test')
        (self.repo/'tracked').write_text('base');git('add','tracked');git('commit','-qm','base')
        self.trace_env=patch.dict('ai.git_observe.ENV',{'MV_GIT_TRACE_SPOOL':str(self.root/'probe-spool')});self.trace_env.start();self.addCleanup(self.trace_env.stop)
        self.sha=git('rev-parse','HEAD');git('remote','add','origin','https://github.com/test/demo_lib.git')
        git('update-ref','refs/remotes/origin/main',self.sha);git('branch','--set-upstream-to=origin/main','main')
        with s.ClosingConnection(self.db) as c:
            c.executescript('''CREATE TABLE projects(project_id INTEGER PRIMARY KEY,slug TEXT,name TEXT,archived INTEGER DEFAULT 0);
                INSERT INTO projects VALUES(1,'demo-lib','demo-lib',0);INSERT INTO projects VALUES(2,'other','other',0);
                CREATE TABLE project_aliases(alias TEXT PRIMARY KEY,project_id INTEGER REFERENCES projects);
                INSERT INTO project_aliases VALUES('demo_lib',1);
                CREATE TABLE private_installation(singleton INTEGER,github_owner TEXT,repository TEXT);
                INSERT INTO private_installation VALUES(1,'demo-org','MegaVault');
                CREATE TABLE hosts(host_id TEXT PRIMARY KEY,name TEXT);INSERT INTO hosts VALUES('H0001','fedora');
                CREATE TABLE repositories(repository_id TEXT PRIMARY KEY,project_id INTEGER REFERENCES projects,
                 location TEXT,kind TEXT,host_id TEXT REFERENCES hosts,worktree_path TEXT,remote_url TEXT,repository_kind TEXT,canonical INTEGER DEFAULT 1);
                ''')
            c.execute('INSERT INTO repositories VALUES(?,?,?,?,?,?,?,?,?)',('R1',1,str(self.repo),'local','H0001',str(self.repo),'https://github.com/test/demo_lib','local_worktree',1))
        with s.ClosingConnection(self.db) as c:
            c.execute("ALTER TABLE projects ADD COLUMN maintenance_status TEXT DEFAULT 'maintained'")
            c.execute("ALTER TABLE projects ADD COLUMN status TEXT DEFAULT 'active'")
            c.execute("CREATE VIEW codex_project_index AS SELECT project_id,slug,status AS legacy_status,maintenance_status,CASE WHEN archived=1 THEN 'ARCHIVED' ELSE 'LOCAL' END AS project_status,archived,NULL AS canonical_host,NULL AS canonical_worktree,NULL AS runtime_host,NULL AS runtime_path FROM projects")
        self.writer=types.SimpleNamespace(RepoLock=lambda slug:contextlib.nullcontext(),start_task=lambda repo,task_id,actor,scope_guard:None)
        owner=patch('ai.git_purify_engine.owner',return_value=self.writer);owner.start();self.addCleanup(owner.stop)
        policy=patch('ai.git_purify_engine.execute',return_value={'status':'PASS','blockers':[],'actions':[]})
        self.policy=policy.start();self.addCleanup(policy.stop)
        self.registry=Registry(self.db);self.registry.migrate()
        self.registry.create(dict(request_key='initial',project_id=2,title='Other',human_description='Esegue il lavoro descritto nel prompt di questa verifica.',prompt_body='Immutable body',is_goal=True,model='gpt-6.1-sol',reasoning='medium',megavault_mode='STRICT'))
        self.migration=s.migrate(self.db)
        with s.connect(self.db,True) as c:
            self.projects=s.resolve(c,'demo_lib');self.row=dict(c.execute('SELECT * FROM repositories').fetchone())
    def api(self,endpoint):
        if '/branches?' in endpoint:return [{'name':'main','commit':{'sha':self.sha}}]
        if '/pulls?' in endpoint:return []
        if '/branches/' in endpoint:return {'commit':{'sha':self.sha}}
        return {'default_branch':'main','archived':False}
    def collect(self):
        with patch('ai.git_observe.gh_api',self.api):return collect_repository(self.row,'fedora',{})
    def save(self):return s.save_observations(self.db,self.projects,self.collect())

    def registered_tip(self):
        with s.connect(self.db, True) as c:
            return tuple(c.execute("SELECT branch,head FROM repositories WHERE repository_id='R1'").fetchone())

    def enable_tip_columns(self):
        with s.writer(self.db) as c:
            c.execute("ALTER TABLE repositories ADD COLUMN branch TEXT")
            c.execute("ALTER TABLE repositories ADD COLUMN head TEXT")
            c.execute("UPDATE repositories SET branch='former',head=NULL WHERE repository_id='R1'")

    def test_verified_tip_refresh_is_atomic_and_preserves_version_history(self):
        self.enable_tip_columns()
        with s.connect(self.db, True) as c:
            before = c.execute("SELECT versione FROM projects WHERE project_id=1").fetchone()[0]
        self.assertEqual(self.save()[0]["purificato"], 1)
        self.assertEqual(self.registered_tip(), ("main", self.sha))
        self.assertFalse(self.save()[0]["changed"])
        with s.connect(self.db, True) as c:
            row = c.execute("SELECT versione,purificato,git_checked_at FROM projects WHERE project_id=1").fetchone()
            self.assertEqual(tuple(row)[:2], (before, 1))
            self.assertIsNotNone(row["git_checked_at"])
            self.assertEqual(c.execute("SELECT COUNT(*) FROM git_version_events").fetchone()[0], 0)
            self.assertFalse(c.execute("PRAGMA foreign_key_check").fetchall())

    def test_only_verified_matching_default_branch_can_update_the_index(self):
        self.enable_tip_columns()
        for case in ("unknown", "other-owner", "wrong-branch", "different-sha", "retired",
                     "unproven", "missing-identity", "unverified-origin", "partial",
                     "null-heads", "invalid-identity"):
            with self.subTest(case=case):
                obs = self.collect()
                repo = next(o for o in obs if o["kind"] == "repository")
                evidence = repo["evidence"]
                if case == "unknown":
                    repo["verified"] = False
                elif case == "other-owner":
                    evidence["identity"] = "another/demo_lib"
                elif case == "wrong-branch":
                    evidence["default_branch"] = "wrong"
                elif case == "different-sha":
                    repo["sha"] = "e" * 40
                elif case == "retired":
                    evidence["retired"] = True
                elif case == "unproven":
                    evidence["ancestry_verified"] = False
                elif case == "missing-identity":
                    repo.pop("inventory_fingerprint")
                elif case == "unverified-origin":
                    repo["flags"]["db_inconsistent"] = 1
                elif case == "partial":
                    evidence.pop("heads")
                elif case == "null-heads":
                    evidence["heads"] = None
                elif case == "invalid-identity":
                    evidence["identity"] = 1
                s.save_observations(self.db, self.projects, obs)
                self.assertEqual(self.registered_tip(), ("former", None))

    def test_older_observation_cannot_regress_registered_tip(self):
        self.enable_tip_columns()
        old = self.ordered_observations(False, "2026-01-01T00:00:00+00:00")
        self.git("commit", "--allow-empty", "-qm", "second")
        self.sha = self.git("rev-parse", "HEAD")
        self.git("update-ref", "refs/remotes/origin/main", self.sha)
        new = self.ordered_observations(False, "2026-01-02T00:00:00+00:00")
        s.save_observations(self.db, self.projects, new)
        result = s.save_observations(self.db, self.projects, old)[0]
        self.assertEqual(result["skipped"], "newer_observation_already_saved")
        self.assertEqual(self.registered_tip(), ("main", self.sha))

    def test_source_index_uses_remote_tip_even_if_local_commit_is_pending(self):
        self.enable_tip_columns()
        self.git("commit", "--allow-empty", "-qm", "not yet published")
        self.assertNotEqual(self.git("rev-parse", "HEAD"), self.sha)
        self.save()
        self.assertEqual(self.registered_tip(), ("main", self.sha))

    def test_inactive_owner_registration_is_left_alone(self):
        self.enable_tip_columns()
        observations = self.collect()
        with s.writer(self.db) as c:
            c.execute("UPDATE projects SET maintenance_status='not_maintained' WHERE project_id=1")
        s.save_observations(self.db, self.projects, observations)
        self.assertEqual(self.registered_tip(), ("former", None))

    def test_deployed_tip_must_match_the_verified_upstream(self):
        self.enable_tip_columns()
        with s.writer(self.db) as c:
            c.execute("ALTER TABLE repositories ADD COLUMN runtime_path TEXT")
            c.execute("UPDATE repositories SET repository_kind='runtime',runtime_path='/opt/example' WHERE repository_id='R1'")
            row = dict(c.execute("SELECT * FROM repositories WHERE repository_id='R1'").fetchone())
        state = {"branch": "local-name", "head": self.sha, "upstream": "refs/remotes/origin/old"}
        evidence = {"identity": "test/demo_lib", "default_branch": "main", "remote_head": self.sha,
                    "ancestry_verified": True, "remote_git": state}
        obs = observation(row, "repository", row["runtime_path"], evidence, dict.fromkeys(s.FLAGS, 0),
                          True, self.sha, source="remote:git+github-api")
        s.save_observations(self.db, self.projects, [obs])
        self.assertEqual(self.registered_tip(), ("former", None))
        state["upstream"] = "refs/remotes/origin/main"
        s.save_observations(self.db, self.projects, [obs])
        self.assertEqual(self.registered_tip(), ("main", self.sha))

    def test_timer_saves_observations_when_version_writer_is_busy(self):
        def busy(path, row, sha):
            with s.writer(path):
                # Verify the evidence committed before the version operation took the lock.
                self.assertEqual(cli.overview(path, self.projects)[0]['purificato'], 1)
                with s.writer(path, timeout=0):
                    self.fail('the competing writer lock should block the version receipt')

        with patch('ai.git_observe.gh_api', self.api), patch.object(cli, 'reconcile_version', side_effect=busy):
            result = cli.sync(self.db, self.projects, state_dir=self.root/'cache', defer_busy_versions=True)
        self.assertEqual(result['deferred_version_repositories'], ['R1'])
        self.assertEqual(result['deltas'][0]['purificato'], 1)
        with s.connect(self.db, True) as conn:
            self.assertEqual(conn.execute('SELECT COUNT(*) FROM git_version_events').fetchone()[0], 0)

    def test_migration_backup_fk_pn_idempotent(self):
        self.assertEqual(s.migrate(self.db),{'migrated':False,'backup':None})
        self.assertEqual(self.registry.show('P1')['prompt_body'],'Immutable body')
        self.assertTrue(self.registry.show('P1')['verification']['VALID'])
        self.assertEqual(Path(self.migration['backup']).stat().st_mode&0o777,0o600)
        with s.connect(self.db,True) as c:
            self.assertEqual(c.execute('PRAGMA integrity_check').fetchone()[0],'ok');self.assertIsNone(c.execute('PRAGMA foreign_key_check').fetchone())
            self.assertEqual(c.execute('SELECT seq FROM sqlite_sequence WHERE name=\'prompt_codex\'').fetchone()[0],1)
        with s.ClosingConnection(self.db) as c:
            with self.assertRaises(sqlite3.IntegrityError):c.execute('UPDATE projects SET git_dirty=2 WHERE project_id=1')

    def test_historical_registration_does_not_mask_or_invalidate_live_repository_coverage(self):
        with s.ClosingConnection(self.db) as c:
            c.execute("INSERT INTO repositories VALUES('OLD',1,'legacy:/retired/source','legacy',NULL,NULL,NULL,'legacy',0)")
        with patch('ai.git_observe.gh_api',self.api),patch('ai.git_cloud.latest') as cloud,patch.object(cli,'reconcile_version',return_value=None):
            result=cli.sync(self.db,self.projects,refresh=True,state_dir=self.root/'cache')
        cloud.assert_not_called()
        self.assertEqual(result['repositories_checked'],1)
        self.assertEqual(result['historical_repository_ids'],['OLD'])
        self.assertEqual(cli.overview(self.db,self.projects)[0]['purificato'],1)
        with s.connect(self.db,True) as c:
            self.assertEqual(c.execute("SELECT location FROM repositories WHERE repository_id='OLD'").fetchone()[0],'legacy:/retired/source')
        for column,value in [('canonical',1),('worktree_path','/missing/operational/repository'),('remote_url','malformed-declared-origin')]:
            with self.subTest(column=column),s.ClosingConnection(self.db) as c:
                c.execute('UPDATE repositories SET '+column+'=? WHERE repository_id=\'OLD\'',(value,))
            with patch('ai.git_observe.gh_api',self.api),patch('ai.git_cloud.latest',return_value=None),patch.object(cli,'reconcile_version',return_value=None):
                result=cli.sync(self.db,self.projects,refresh=True,state_dir=self.root/'cache')
            self.assertEqual(result['historical_repository_ids'],[])
            self.assertNotEqual(cli.overview(self.db,self.projects)[0]['purificato'],1)
            with s.ClosingConnection(self.db) as c:
                c.execute('UPDATE repositories SET '+column+'=? WHERE repository_id=\'OLD\'',(0 if column=='canonical' else None,))
    def test_clean_dirty_unknown_stale_and_sqlite_only_overview(self):
        self.save()
        with patch('subprocess.run',side_effect=AssertionError('overview invoked subprocess')):
            self.assertEqual(cli.overview(self.db,self.projects)[0]['purificato'],1)
        (self.repo/'tracked').write_text('changed')
        self.save();self.assertEqual(cli.overview(self.db,self.projects)[0]['purificato'],0)
        unknown=collect_repository(self.row,'unreachable')
        s.save_observations(self.db,self.projects,unknown)
        self.assertIsNone(cli.overview(self.db,self.projects)[0]['purificato'])
        self.assertIsNone(cli.overview(self.db,self.projects,at=datetime.now(timezone.utc)+timedelta(hours=3))[0]['purificato'])

    def test_live_engine_blocker_updates_metadata_even_with_clean_git_flags(self):
        self.save();self.assertEqual(cli.overview(self.db,self.projects)[0]['purificato'],1)
        self.policy.return_value={'status':'BLOCKED','blockers':[{'reason':'extra recovery ref preserved'}],'actions':[]}
        self.save()
        item=cli.overview(self.db,self.projects)[0]
        self.assertEqual(item['purificato'],0)
        self.assertIn('live purification inventory: BLOCKED',cli.gate_reasons(item))
        self.policy.side_effect=ValueError('inventory changed during scan')
        self.save();self.assertIsNone(cli.overview(self.db,self.projects)[0]['purificato'])
    def ordered_observations(self,dirty,stamp):
        file=self.repo/'overtaken-scan.txt'
        if dirty:file.write_text('isolated test contribution')
        else:file.unlink(missing_ok=True)
        obs=self.collect()
        for item in obs:item['checked_at']=stamp
        return obs
    def test_late_old_dirty_scan_cannot_replace_new_clean_project_receipt(self):
        old=self.ordered_observations(True,'2026-01-01T00:00:00+00:00')
        new=self.ordered_observations(False,'2026-01-02T00:00:00+00:00')
        s.save_observations(self.db,self.projects,new)
        result=s.save_observations(self.db,self.projects,old)[0]
        self.assertEqual(result['skipped'],'newer_observation_already_saved')
        with s.connect(self.db,True) as c:
            row=c.execute('SELECT purificato,git_dirty,git_checked_at FROM projects WHERE project_id=1').fetchone()
        self.assertEqual(tuple(row),(1,0,'2026-01-02T00:00:00+00:00'))
    def test_late_old_clean_scan_cannot_hide_new_dirty_observation(self):
        old=self.ordered_observations(False,'2026-01-01T00:00:00+00:00')
        new=self.ordered_observations(True,'2026-01-02T00:00:00+00:00')
        s.save_observations(self.db,self.projects,new)
        result=s.save_observations(self.db,self.projects,old)[0]
        self.assertEqual(result['purificato'],0)
        with s.connect(self.db,True) as c:
            row=c.execute('SELECT purificato,git_dirty,git_checked_at FROM projects WHERE project_id=1').fetchone()
        self.assertEqual(tuple(row),(0,1,'2026-01-02T00:00:00+00:00'))

    def test_alias_scope_unknown_and_offline_no_calls(self):
        with s.connect(self.db,True) as c:
            self.assertEqual(s.resolve(c,'demo_lib')[0]['project_id'],1)
            with self.assertRaises(ValueError):s.resolve(c,'not-there')
        before=self.db.read_bytes()
        with patch('ai.git_purity.collect_repository',side_effect=AssertionError('offline access')):
            self.assertTrue(cli.sync(self.db,self.projects,offline=True)['offline'])
        self.assertEqual(before,self.db.read_bytes())
        with patch('ai.git_purity.collect_repository',side_effect=lambda r,h,cache: self.collect()) as mocked,patch('ai.git_cloud.latest',return_value=None):
            cli.sync(self.db,self.projects,state_dir=self.root/'cache')
            self.assertEqual(mocked.call_count,1);self.assertEqual(mocked.call_args.args[0]['project_id'],1)
    def test_versions_idempotent_concurrent_and_no_scan_bump(self):
        self.save();first=cli.overview(self.db,self.projects)[0]
        self.save();second=cli.overview(self.db,self.projects)[0]
        self.assertEqual(first['fingerprint'],second['fingerprint'])
        self.assertGreater(second['checked_at'],first['checked_at'])
        with s.connect(self.db,True) as c:self.assertEqual(c.execute('SELECT versione FROM projects WHERE project_id=1').fetchone()[0],1)
        with concurrent.futures.ThreadPoolExecutor(max_workers=5) as pool:
            versions=list(pool.map(lambda _:s.version_event(self.db,1,self.sha,'verified-test'),range(8)))
        self.assertEqual(set(versions),{2})
        self.assertEqual(s.version_event(self.db,1,'a'*40,'verified-test'),3)
        with s.writer(self.db) as c:c.execute("UPDATE projects SET git_version_source='version.txt' WHERE project_id=2")
        with self.assertRaises(ValueError):s.version_event(self.db,2,'b'*40,'test')
        self.assertEqual(s.version_event(self.db,2,'b'*40,'test',65),65)
        with self.assertRaises(ValueError):s.version_event(self.db,2,'c'*40,'test',64)

    def test_nv_history_uses_exact_local_ancestry_when_provider_diff_is_unavailable(self):
        previous = self.sha
        self.git('commit', '--allow-empty', '-qm', 'Published documentation update')
        self.sha = self.git('rev-parse', 'HEAD')
        with s.writer(self.db) as conn:
            conn.execute("UPDATE projects SET git_version_source='NV.txt' WHERE project_id=1")
            conn.execute("INSERT INTO git_version_events VALUES(?,?,?,?,?)",
                         (1, previous, 1, 'verified-test', s.utc()))

        def api(endpoint, **kwargs):
            return None if '/compare/' in endpoint else self.api(endpoint)

        with patch.object(cli, 'gh_api', api), patch.object(cli, 'published_nv', return_value=1):
            self.assertEqual(cli.verify_integrated_version(self.db, 1, self.sha), 1)
            self.git('remote', 'set-url', 'origin', 'https://github.com/test/unrelated.git')
            with self.assertRaisesRegex(ValueError, 'comparison unavailable'):
                cli.verify_integrated_version(self.db, 1, self.sha)

    def test_snapshot_timestamp_and_no_current_claim(self):
        data={'started':'2020-01-01T00:00:00+00:00','rows':[self.row],'local':[]}
        snapshot=self.root/'old.json';snapshot.write_text(json.dumps(data))
        with s.writer(self.db) as c:import_historical(c,snapshot);import_historical(c,snapshot)
        with s.connect(self.db,True) as c:
            self.assertEqual(c.execute('SELECT count(*) FROM git_observations').fetchone()[0],1)
            self.assertEqual(c.execute('SELECT checked_at FROM git_observations').fetchone()[0],data['started'])
            import hashlib
            self.assertEqual(c.execute('SELECT source FROM git_observations').fetchone()[0],
                             'inventory:sha256:' + hashlib.sha256(snapshot.read_bytes()).hexdigest())
            self.assertIsNone(c.execute('SELECT purificato FROM projects WHERE project_id=1').fetchone()[0])
    def test_goals_preview_no_writes_reserve_once_and_active_pr(self):
        (self.repo/'untracked').write_text('test');self.save()
        before=self.db.read_bytes()
        items=cli.overview(self.db,self.projects,True)
        self.assertEqual(before,self.db.read_bytes())
        self.assertFalse(items[0]['goal_preview']['eligible'])
        items[0]['anomalies'].append('conflicts')
        proposal=cli.goal_preview(items[0])
        self.assertTrue(proposal['eligible'])
        self.assertIn('Task — Git purity:', proposal['body'])
        self.assertNotIn('registered Pn',proposal['body'])
        self.assertFalse(hasattr(cli,'reserve_goals'))
        with s.connect(self.db,True) as c:
            self.assertEqual(c.execute('SELECT count(*) FROM prompt_codex').fetchone()[0],1)

    def test_safe_upstream_and_precondition_changes(self):
        self.git('branch','--unset-upstream');self.save()
        items=cli.overview(self.db,self.projects);planned=cli.plan(items)
        self.assertEqual(len(planned['actions']),1)
        (self.repo/'untracked').write_text('changed')
        with patch('ai.git_purity.gh_api',self.api):
            self.assertFalse(cli.apply_safe(self.db,self.projects,planned)[0]['applied'])
        (self.repo/'untracked').unlink()
        with patch('ai.git_purity.gh_api',self.api),patch('ai.git_purity.sync') as post:
            self.assertTrue(cli.apply_safe(self.db,self.projects,planned)[0]['applied']);self.assertEqual(post.call_args.args[1][0]['project_id'],1)
        self.assertEqual(self.git('rev-parse','--abbrev-ref','@{upstream}'),'origin/main')
    def test_trace_resolves_head_without_the_worktree_index(self):
        self.git('tag', 'main')
        self.assertEqual(state(self.repo), (self.sha, 'main'))
        linked = self.root / 'linked'
        self.git('worktree', 'add', '-qb', 'topic', str(linked))
        self.assertEqual(state(linked), (self.sha, 'topic'))
        self.git('switch', '--detach', self.sha)
        self.assertEqual(state(self.repo), (self.sha, None))

        unborn = self.root / 'unborn'
        bare = self.root / 'bare'
        subprocess.run(['/usr/bin/git', 'init', '-q', '-b', 'pending', str(unborn)], check=True)
        subprocess.run(['/usr/bin/git', 'init', '-q', '--bare', str(bare)], check=True)
        self.assertEqual(state(unborn), (None, 'pending'))
        self.assertEqual(state(bare), (None, None))

    def test_trace2_real_pipe_redaction_retry_append_only(self):
        secret='REDACTION-{}'.format(self.sha[:8])
        argv,cmd=sanitized_command(['-c','http.extraHeader=Authorization: Bearer '+secret,'ls-remote','https://{}@github.com/test/repo'.format('user:' + secret),'--symref'])
        self.assertNotIn(secret,json.dumps(argv));self.assertEqual(cmd,'ls-remote')
        cwd=os.getcwd();os.chdir(self.repo)
        try:code=wrap(['status','--short'],self.root/'spool')
        finally:os.chdir(cwd)
        self.assertEqual(code,0)
        events=list((self.root/'spool').glob('*.json'));event=json.loads(events[0].read_text())
        self.assertFalse(event['trace2_observed']);self.assertIsNone(event['initial_head'])
        self.assertEqual(event['event_count'],1);self.assertEqual(event['total_duration'],event['duration'])
        original=events[0].read_bytes();self.assertEqual(ingest(self.db,self.root/'spool')['inserted'],1)
        events[0].write_bytes(original);self.assertEqual(ingest(self.db,self.root/'spool')['inserted'],0)
        with s.connect(self.db) as c:
            self.assertEqual(c.execute('SELECT project_id FROM git_history').fetchone()[0],1)
            with self.assertRaises(sqlite3.IntegrityError):c.execute('DELETE FROM git_history')
            with self.assertRaises(sqlite3.IntegrityError):c.execute("UPDATE git_history SET actor='altered'")

    def test_trace_aggregation_preserves_mutation_error_and_pn_context(self):
        spool=self.root/'aggregate-spool';thread='11111111-1111-4111-8111-111111111111'
        cwd=os.getcwd();os.chdir(self.repo)
        try:
            with patch.dict(os.environ,{'MV_PN':'P1','CODEX_THREAD_ID':thread}):
                for _ in range(5):self.assertEqual(wrap(['status','--short'],spool),0)
                self.assertNotEqual(wrap(['rev-parse','does-not-exist'],spool),0)
                self.assertEqual(wrap(['switch','-c','trace-test'],spool),0)
        finally:os.chdir(cwd)
        events=[json.loads(path.read_text()) for path in spool.glob('*.json')]
        self.assertEqual(len(events),3)
        query=next(event for event in events if event.get('event_count')==5)
        self.assertEqual(query['session'],thread);self.assertEqual(query['prompt_id'],'P1')
        self.assertIsNone(query['initial_head']);self.assertIsNone(query['final_head'])
        important=[event for event in events if event is not query]
        self.assertTrue(any(event['exit_code']!=0 for event in important))
        mutation=next(event for event in important if event['mutating'])
        self.assertEqual(mutation['initial_head'],self.sha);self.assertEqual(mutation['final_head'],self.sha)
        self.assertEqual(mutation['initial_branch'],'main');self.assertEqual(mutation['final_branch'],'trace-test')
        self.assertEqual(ingest(self.db,spool)['inserted'],3)
        with s.connect(self.db,True) as c:
            aggregate=c.execute('SELECT * FROM git_history WHERE event_count=5').fetchone()
            self.assertEqual(aggregate['prompt_id'],1);self.assertEqual(aggregate['session'],thread)
            self.assertGreater(aggregate['total_duration'],0)
            self.assertEqual(c.execute('SELECT count(*) FROM git_history WHERE exit_code!=0').fetchone()[0],1)
            self.assertEqual(c.execute('SELECT count(*) FROM git_history WHERE initial_head IS NOT NULL').fetchone()[0],1)
            self.assertEqual(c.execute("SELECT final_branch FROM git_history WHERE initial_branch='main'").fetchone()[0],'trace-test')

    def test_spool_count_includes_pending_and_claimed_entries_only(self):
        spool = self.root / "spool-count"
        self.assertEqual(_spool_count(spool), 0)
        spool.mkdir()
        for name in ("a.json", "b.json.ingesting", ".old.json", "c.tmp", ".spool.lock", "d.json.bak"):
            (spool / name).touch()
        self.assertEqual(_spool_count(spool), 3)

    def test_trace_drains_oldest_files_and_preserves_colliding_claims(self):
        spool = self.root / 'trace-drain'
        spool.mkdir()
        linked = str(self.root / 'linked worktree')
        observations = self.collect()
        for item in observations:
            if item['kind'] == 'worktree':
                item['key'] = linked
        s.save_observations(self.db, self.projects, observations)
        base = dict(timestamp_utc='2026-01-01T00:00:00.000000+00:00',
                    worktree=linked, actor='systemd', command_json=['git','status'],
                    origin='git-trace2-pipe', coverage='test', exit_code=0,
                    trace_session_count=0)
        files = [('same.json.ingesting', '1', 1), ('same.json', '2', 5),
                 ('a-recent.json', '3', 4), ('z-old.json', '4', 2)]
        for filename, event_id, modified in files:
            target = spool / filename
            target.write_text(json.dumps(dict(base, event_id=event_id * 64)))
            os.utime(target, (modified, modified))

        first = drain_spool(self.db, spool, batch_size=2, max_batches=1)
        self.assertEqual(first['consumed'], 2)
        self.assertEqual(first['remaining'], 2)
        self.assertEqual({p.name for p in spool.glob('*.json')}, {'same.json', 'a-recent.json'})
        follow = drain_spool(self.db, spool, batch_size=1)
        self.assertEqual((follow['batches'], follow['consumed'], follow['remaining']), (2, 2, 0))
        with s.connect(self.db, True) as conn:
            self.assertEqual(tuple(conn.execute('SELECT sum(event_count),min(project_id) FROM git_history').fetchone()),
                             (4, 1))

    def test_trace_drain_reports_busy_writer_and_leaves_claim_for_retry(self):
        spool = self.root / 'trace-defer'
        spool.mkdir()
        (spool / 'pending.json').write_text('{}')
        with patch.object(s, 'writer', side_effect=s.WriterBusy('canonical writer busy')):
            result = drain_spool(self.db, spool)
        self.assertTrue(result['deferred'])
        self.assertEqual(result['remaining'], 1)
        self.assertTrue((spool / 'pending.json.ingesting').exists())

    def test_trace_legacy_spool_aggregates_and_recovers_claim(self):
        spool=self.root/'legacy-spool';spool.mkdir()
        base=dict(timestamp_utc='2026-01-01T00:00:00.000000+00:00',worktree=str(self.repo),
                  actor='user-or-automation',prompt_id=None,command_json=['git','status','--short'],duration=.01,
                  exit_code=0,initial_head=self.sha,final_head=self.sha,origin='git-trace2-pipe',
                  coverage='legacy coverage',mutating=False,trace2_observed=True)
        for number in (1,2):
            event=dict(base,event_id=str(number)*64,session=f'20260101T00000{number}.000000Z-Hhost-P0000000{number}')
            suffix='.json.ingesting' if number==1 else '.json'
            (spool/(event['event_id']+suffix)).write_text(json.dumps(event))
        transition=dict(base,event_id='3'*64,session='20260101T000003.000000Z-Hhost-P00000003',final_head='a'*40)
        (spool/(transition['event_id']+'.json')).write_text(json.dumps(transition))
        result=ingest(self.db,spool)
        self.assertEqual(result['inserted'],2);self.assertEqual(result['represented'],3)
        self.assertEqual(result['consumed'],3);self.assertEqual(result['remaining'],0)
        with s.connect(self.db,True) as c:
            row=c.execute('SELECT * FROM git_history WHERE event_count=2').fetchone()
            self.assertEqual(row['event_count'],2);self.assertEqual(row['trace_session_count'],2)
            self.assertIsNone(row['session']);self.assertEqual(row['total_duration'],.02)
            self.assertEqual(c.execute('SELECT final_head FROM git_history WHERE initial_head!=final_head').fetchone()[0],'a'*40)
    def test_remote_failure_not_missing_and_cloud_no_local_inference(self):
        with patch('ai.git_observe.gh_api',return_value=None):obs=collect_repository(self.row,'fedora',{})
        self.assertTrue(any(not o['verified'] for o in obs));self.assertFalse(any(o['flags'].get('remote_missing') for o in obs))
        artifact={'checked_at':s.utc(),'run_url':'https://github.com/test/repo/actions/runs/1','run_sha':self.sha,'repositories':[{'repository_id':'R1','identity':'test/demo_lib','verified':True,'heads':{'main':self.sha},'prs':[],'default':'main'}]}
        cloud=reconcile([self.row],artifact);self.assertEqual(cloud[0]['source'],'github-actions:artifact');self.assertEqual(cloud[0]['flags'],{})
    def test_exemption_and_invalidation(self):
        (self.repo/'untracked').write_text('test');self.save()
        with s.writer(self.db) as c:
            for name in ('untracked','dirty','dirty_worktrees'):
                c.execute('INSERT INTO git_exemptions VALUES(?,?,?,?,?,?)',(1,'R1',name,'*','intentional test data','2099-01-01T00:00:00+00:00'))
        self.assertIsNone(cli.overview(self.db,self.projects)[0]['purificato'])
        self.save();self.assertEqual(cli.overview(self.db,self.projects)[0]['purificato'],1)
        with s.writer(self.db) as c:c.execute("UPDATE repositories SET remote_url='https://github.com/test/changed' WHERE repository_id='R1'")
        self.assertIsNone(cli.overview(self.db,self.projects)[0]['purificato'])
    def test_schema_tamper_and_identity_race_fail_closed(self):
        obs=self.collect()
        with s.writer(self.db) as c:c.execute("UPDATE repositories SET remote_url='https://github.com/test/new' WHERE repository_id='R1'")
        with self.assertRaisesRegex(ValueError,'identity changed'):s.save_observations(self.db,self.projects,obs)
        with s.writer(self.db) as c:c.execute('DROP TRIGGER git_history_no_delete')
        with s.connect(self.db,True) as c:self.assertFalse(s.schema_ready(c))
        with self.assertRaisesRegex(ValueError,'migration'):
            cli.sync(self.db,self.projects,state_dir=self.root/'state')

    def test_integrated_versions_ignore_operational_changes(self):
        self.assertEqual(cli.reconcile_version(self.db,self.row,self.sha),1)
        def compare_files(files):return {'status':'ahead','files':[{'filename':f} for f in files]}
        with patch('ai.git_purity.gh_api',return_value=compare_files(['megavault.sqlite'])):
            self.assertEqual(cli.reconcile_version(self.db,self.row,'a'*40),1)
        with patch('ai.git_purity.gh_api',return_value=compare_files(['ai/code.py'])):
            self.assertEqual(cli.reconcile_version(self.db,self.row,'b'*40),1)
            self.assertEqual(cli.reconcile_version(self.db,self.row,'b'*40),1)

    def test_writer_bounded_contention(self):
        with s.writer(self.db):
            with self.assertRaises(TimeoutError):
                with s.writer(self.db,timeout=.05):pass

    def test_status_rename_parser(self):
        self.assertEqual(statuses('R  target\0source\0 M tracked\0?? untracked\0'),['R ',' M','??'])

    def mass_fixture(self):
        self.git('remote','set-url','origin','https://github.com/demo-org/MegaVault.git')
        other=self.root/'other'
        subprocess.run(['/usr/bin/git','clone','-q','--no-local',str(self.repo),str(other)],check=True)
        subprocess.run(['/usr/bin/git','-C',str(other),'remote','set-url','origin','https://github.com/test/other.git'],check=True)
        with s.writer(self.db) as c:
            c.execute("INSERT INTO projects(project_id,slug,name) VALUES(9,'megavault','MegaVault')")
            c.execute("UPDATE repositories SET project_id=9,remote_url='https://github.com/demo-org/MegaVault.git' WHERE repository_id='R1'")
            c.execute('INSERT INTO repositories VALUES(?,?,?,?,?,?,?,?,?)',('R2',1,str(other),'local','H0001',str(other),'https://github.com/test/other.git','local_worktree',1))
            # Project 2 is active but unobservable; it must not be called clean.
            projects=s.resolve(c,all_projects=True)
        return projects,other

    def test_mass_plan_live_read_only_and_explicit_exclusions(self):
        projects,_=self.mass_fixture();before=self.db.read_bytes()
        with patch('ai.git_purity.purify_project',return_value={'status':'BLOCKED','blockers':[{'reason':'active owner'}],'actions':[]}) as live:
            result=cli.mass_plan(self.db,projects)
            self.assertEqual([p['project_id'] for p in result['phases']],[9,1,2])
            self.assertTrue(result['read_only'])
            self.assertEqual(live.call_count,2)
            self.assertTrue(all(not c.kwargs['apply'] and c.kwargs['bulk'] for c in live.call_args_list))
            live.reset_mock()
            result=cli.mass_plan(self.db,projects,exclude=['megavault'])
            self.assertEqual(live.call_count,1)
            self.assertNotIn(9,{p['project_id'] for p in result['phases']})
            for json_mode in ([],['--json']):
                out=io.StringIO()
                with patch('sys.stdout',out):
                    self.assertEqual(cli.dispatch(['mv-git-purify','--db',str(self.db),'--all','--plan',*json_mode]),0)
                if json_mode:self.assertEqual(json.loads(out.getvalue())['phases'][0]['project_id'],9)
                else:self.assertIn('Phase 1 — megavault',out.getvalue())
        self.assertEqual(before,self.db.read_bytes())

    def test_project_apply_refreshes_metadata_and_does_not_change_version(self):
        (self.repo/'untracked').write_text('recoverable')
        self.save();self.assertEqual(cli.overview(self.db,self.projects)[0]['purificato'],0)
        (self.repo/'untracked').unlink()
        with patch('ai.git_observe.gh_api',self.api),patch('ai.git_purity.gh_api',self.api),patch('ai.git_cloud.latest',return_value=None):
            result=cli.purify_project(self.db,self.projects,apply=True)
        self.assertEqual(result['status'],'PASS')
        self.assertEqual(result['metadata']['purificato'],1)
        self.assertEqual(cli.overview(self.db,self.projects)[0]['purificato'],1)
        self.assertEqual(cli.overview(self.db,self.projects)[0]['versione'],1)

    def test_mass_blocks_only_affected_repository_and_rechecks_bulk_scope(self):
        projects,_=self.mass_fixture()
        with patch('ai.git_purity.purify_project',side_effect=[ValueError('first repository changed'),{'status':'PASS','blockers':[],'performed':[]}]) as apply:
            result=cli.mass_apply(self.db,projects,chat_id='feed0000-0000-4000-8000-000000000001')
        self.assertEqual(result['status'],'PARTIAL')
        self.assertEqual(len(result['phases']),3)
        self.assertEqual(result['phases'][1]['status'],'PASS')
        self.assertEqual(apply.call_count,2)
        self.assertTrue(all(c.kwargs['bulk'] and c.kwargs['apply'] for c in apply.call_args_list))
        self.assertEqual(result['counts'],{'projects':3,'clean':1,'pending':2,'repositories':2})

    def test_failed_post_purification_refresh_invalidates_old_clean_receipt(self):
        self.save()
        with patch('ai.git_purity.sync',side_effect=ValueError('observation unavailable')):
            result=cli.purify_project(self.db,self.projects,apply=True)
        self.assertEqual(result['status'],'PARTIAL')
        self.assertIsNone(result['metadata']['purificato'])
        self.assertTrue(cli.overview(self.db,self.projects)[0]['stale'])

    def test_explicit_archive_review_uses_terminal_history_owner_capability(self):
        self.save();chat='feed0000-0000-4000-8000-000000000001'
        review=self.root/'review.json';review.write_text(json.dumps({'chat_id':chat,'worktree':str(self.root/'owned-source')}))
        records=self.root/'native-tasks';records.mkdir();(records/'terminal.json').write_text(json.dumps({'worktree':str(self.root/'owned-source'),'status':'merged'}))
        self.writer._task_dir_for_slug=lambda slug:records
        self.writer._repo_slug=lambda repo:'test/demo_lib'
        calls=[]
        def archive(repo,review_path,*,scope_guard=None,allow_reviewed_terminal_history=False):
            scope_guard(repo,'test/demo_lib');calls.append(allow_reviewed_terminal_history)
            return {'status':'archived'}
        with patch('ai.git_observe.gh_api',self.api),patch('ai.git_purity.gh_api',self.api),patch('ai.git_cloud.latest',return_value=None),patch.dict(sys.modules,{'repo_gc':types.SimpleNamespace(archive_reviewed_worktree=archive)}):
            result=cli.purify_project(self.db,self.projects,apply=True,archive_reviews=[review],archive_chat_id=chat)
            review.write_text(json.dumps({'chat_id':chat,'worktree':str(self.root/'unowned-source')}))
            cli.purify_project(self.db,self.projects,apply=True,archive_reviews=[review],archive_chat_id=chat)
        self.assertEqual(calls,[True,False]);self.assertEqual(result['archives'],[{'status':'archived'}])

    def test_closed_source_retirement_preserves_native_repository_case(self):
        self.save();chat='feed0000-0000-4000-8000-000000000001';calls=[]
        self.writer._repo_slug=lambda repo:'test/Demo_Lib'
        def retire(slug,branch,*,expected_head,canonical_sha,chat_id,reason,scope_guard):
            scope_guard(self.repo,slug);calls.append(slug);return {'status':'superseded'}
        self.writer.retire_integrated_closed_task=retire
        review=self.root/'closed-review.json';review.write_text(json.dumps(dict(closed_pr_retirement=True,
            chat_id=chat,branch='task/closed',expected_head=self.sha,canonical_sha=self.sha,reason='source integrated elsewhere')))
        with patch('ai.git_observe.gh_api',self.api),patch('ai.git_purity.gh_api',self.api),patch('ai.git_cloud.latest',return_value=None),patch.dict(sys.modules,{'repo_gc':types.SimpleNamespace(archive_reviewed_worktree=lambda *a:None)}):
            result=cli.purify_project(self.db,self.projects,apply=True,archive_reviews=[review],archive_chat_id=chat)
        self.assertEqual(calls,['test/Demo_Lib']);self.assertEqual(result['archives'],[{'status':'superseded'}])

    def test_explicit_ci_recovery_is_disabled(self):
        self.policy.return_value={'status':'BLOCKED','blockers':[],
                                  'inventory':{'open_prs':[{'number':7}]}}
        with patch('ai.git_observe.gh_api',self.api),patch('ai.git_purity.gh_api',self.api),\
             patch('ai.git_cloud.latest',return_value=None),\
             patch('ai.git_actions_recovery.recover_repository',return_value={'result':'PASS_GITHUB'}) as recover:
            result=cli.purify_project(self.db,self.projects,apply=True)
            self.assertEqual(result['status'],'BLOCKED') # An open PR is not yet integrated.
            with self.assertRaisesRegex(ValueError,'GitHub Actions recovery is disabled'):
                cli.purify_project(self.db,self.projects,apply=True,recover_ci=True)
            with self.assertRaisesRegex(ValueError,'GitHub Actions recovery is disabled'):
                cli.mass_apply(self.db,self.projects,recover_ci=True)
            recover.assert_not_called()

    def test_mass_identity_and_single_project_compatibility(self):
        self.save();out=io.StringIO()
        with patch('sys.stdout',out),patch('ai.git_purity.purify_project',return_value={'status':'PASS','live':True}) as live:
            self.assertEqual(cli.dispatch(['mv-git-purify','--db',str(self.db),'--project-id','1','--plan','--json']),0)
        self.assertEqual(json.loads(out.getvalue()),{'status':'PASS','live':True})
        live.assert_called_once()
        self.assertEqual(live.call_args.args[0],self.db)
        self.assertEqual(live.call_args.args[1][0]['project_id'],1)
        self.assertFalse(live.call_args.kwargs['apply'])
        self.assertIsNone(live.call_args.kwargs['repository_id'])
        with patch('ai.git_purity.purify_project',return_value={'status':'PASS'}):
            self.assertEqual(cli.mass_plan(self.db,self.projects)['counts']['projects'],1)

    def test_reconcile_command_fresh_receipt_and_existing_writer(self):
        # A native Git task replaces the old Pn launch receipt completely.
        task=self.root/'task'
        self.git('worktree','add','-qb','task/mv22-native',str(task))
        (self.repo/'tracked').write_text('local contribution')
        self.writer.start_task=lambda repo,task_id,actor,scope_guard: {'worktree':str(task)}
        argv=['mv-git-purify','--db',str(self.db),'--project-id','1','--reconcile',
              '--task-id','mv22-native','--include','tracked',
              '--preservation-dir',str(self.root/'preservation'),'--json']
        output=io.StringIO()
        with patch('sys.stdout',output):
            self.assertEqual(cli.dispatch(argv),4)
        result=json.loads(output.getvalue())
        self.assertEqual(result['status'],'IN INTEGRAZIONE')
        self.assertEqual(result['task_id'],'mv22-native')
        self.assertNotIn('protocol_resolution',result)
        output=io.StringIO()
        with patch('sys.stdout',output):
            self.assertEqual(cli.dispatch(argv+['--resume-reconcile',str(Path(result['preservation'])/'provenance.json')]),4)
        self.assertEqual(json.loads(output.getvalue())['preservation'],result['preservation'])
        self.assertEqual((task/'tracked').read_text(),'local contribution')
        self.assertEqual((self.repo/'tracked').read_text(),'local contribution')
        with s.connect(self.db,True) as c:
            self.assertEqual(c.execute('SELECT count(*) FROM prompt_codex').fetchone()[0],1)
        with patch.object(self.writer,'start_task',side_effect=ValueError('writer unavailable')),patch('sys.stderr',io.StringIO()):
            self.assertEqual(cli.dispatch(argv),2)

    def test_reconcile_registered_alternate_source_preserves_original(self):
        source=self.root/'alternate-source';target=self.root/'task'
        self.git('worktree','add','-qb','codex/valid-local',str(source))
        self.git('worktree','add','-qb','task/native-source',str(target))
        (source/'tracked').write_text('valid alternate-source change')
        self.writer.start_task=lambda repo,task_id,actor,scope_guard: {'worktree':str(target)}
        argv=['mv-git-purify','--db',str(self.db),'--project-id','1','--reconcile',
              '--source-worktree',str(source),'--task-id','native-source','--include','tracked',
              '--preservation-dir',str(self.root/'preservation'),'--json']
        with patch('sys.stdout',io.StringIO()):self.assertEqual(cli.dispatch(argv),4)
        self.assertEqual((target/'tracked').read_text(),'valid alternate-source change')
        self.assertEqual((source/'tracked').read_text(),'valid alternate-source change')
        self.assertFalse(self.git('status','--porcelain'))

    def test_reviewed_integrated_branch_deletion_cli_requires_explicit_apply(self):
        spec = 'codex/done=' + self.sha
        common = ['mv-git-purify','--db',str(self.db),'--project-id','1',
                  '--delete-integrated-branch',spec]
        with patch('ai.git_purity.purify_project',return_value={'status':'PASS'}) as apply, \
                patch('sys.stderr',io.StringIO()), patch('sys.stdout',io.StringIO()):
            self.assertEqual(cli.dispatch([*common,'--plan']),2)
            self.assertEqual(cli.dispatch([*common,'--apply-safe','--chat-id','fake']),2)
            apply.assert_not_called()
            self.assertEqual(cli.dispatch([*common,'--apply-safe']),0)
            self.assertEqual(apply.call_args.kwargs['delete_integrated_branches'],[spec])
            self.assertTrue(apply.call_args.kwargs['apply'])

    def test_archive_review_needs_apply_mode_and_fresh_prompt_identity(self):
        common=['mv-git-purify','--db',str(self.db),'--project-id','1','--archive-review',str(self.root/'review.json')]
        with patch('ai.git_purity.purify_project',side_effect=AssertionError('must not mutate')),patch('sys.stderr',io.StringIO()):
            self.assertEqual(cli.dispatch([*common,'--plan']),2)
            self.assertEqual(cli.dispatch([*common,'--apply-safe']),2)

    def test_mv21_monitor_template_does_not_create_legacy_pn(self):
        output=io.StringIO()
        with contextlib.redirect_stdout(output):
            self.assertEqual(cli.dispatch(['git-purity','monitor-config','--db',str(self.db)]),0)
        prompt=json.loads(output.getvalue())['prompt']
        self.assertIn('never create Pn/Batch',prompt)
        self.assertNotIn('Reserve canonical Pn',prompt)

    def test_dirty_plan_reconciliation_and_no_false_clean(self):
        (self.repo/'tracked').write_text('local change');self.save()
        item=cli.overview(self.db,self.projects,True)[0]
        self.assertEqual(item['reconciliation']['state'],'BLOCCATA')
        self.assertIn('ALL legitimate modifications',item['goal_preview']['body'])
        self.assertNotIn('registered Pn', item['goal_preview']['body'])
        self.assertNotIn('PN_PROTOCOL.md', item['goal_preview']['body'])
        self.assertIn('no Pn/Batch', item['goal_preview']['body'])
        self.assertNotIn('no reset, deletion, merge,',item['goal_preview']['body'])
        self.assertTrue(cli.plan([item])['reconciliation'][0]['steps'])

if __name__=='__main__':unittest.main()
