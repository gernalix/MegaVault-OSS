"""Canonical cutover preserves identity, release history and command authorization."""
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch
from ai import repository_cutover as owner


class CutoverTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        self.db=self.root/'state.sqlite'
        self.receipt=self.root/'receipt.json'
        with sqlite3.connect(self.db, factory=owner.store.ClosingConnection) as c:
            c.executescript('''
            CREATE TABLE projects(project_id INTEGER PRIMARY KEY,versione INTEGER,git_version_source TEXT);
            CREATE TABLE repositories(repository_id TEXT PRIMARY KEY,project_id INTEGER,location TEXT,kind TEXT,branch TEXT,head TEXT,status TEXT,canonical INTEGER,repository_kind TEXT,host_id TEXT,worktree_path TEXT,remote_url TEXT,runtime_path TEXT);
            CREATE TABLE project_operations(operation_id INTEGER PRIMARY KEY,project_id INTEGER,operation TEXT,workdir TEXT,source_ref TEXT,source_digest TEXT,execution_allowed INTEGER,enabled_status TEXT);
            CREATE TABLE git_history(event_id TEXT PRIMARY KEY,timestamp_utc TEXT,project_id INTEGER,repository_id TEXT,actor TEXT,command_json TEXT,exit_code INTEGER,initial_head TEXT,final_head TEXT,origin TEXT,coverage TEXT);
            CREATE TABLE git_version_events(project_id INTEGER,sha TEXT,version INTEGER,source TEXT,observed_at TEXT);
            INSERT INTO projects VALUES(5,2,'NV.txt');
            INSERT INTO repositories VALUES('R5',5,'/old','git','main','old','active',1,'git','local','/old','https://github.com/example/old','/runtime/keeper');
            INSERT INTO project_operations VALUES(3,5,'verify','/old','manifest','digest',0,'disabled');
            INSERT INTO git_version_events VALUES(5,'release',2,'github:integrated-head','2026-01-01');
            ''')
            c.row_factory=sqlite3.Row
            before=dict(c.execute('SELECT * FROM repositories').fetchone())
        self.plan={'project_id':5,'version':2,'before':before,'after':{'worktree_path':'/new','remote_url':'https://github.com/example/new','branch':'main','head':'a'*40,'tree':'b'*40,'github_id':123},'source_main':'c'*40,'private_manifest':'/private/binding.json','preservation':[{'repo':'example/old','github_id':12}]}
        self.verified={'private':False,'head':'a'*40,'manifest':{'commands':[{'key':'verify','source_digest':'digest'}]}}
        self.mock=patch.object(owner,'verify_target',return_value=self.verified).start()
        self.addCleanup(patch.stopall)

    def rows(self,table):
        with sqlite3.connect(self.db, factory=owner.store.ClosingConnection) as c:return c.execute('SELECT * FROM '+table).fetchall()

    def test_prepare_is_read_only_and_private_target_cannot_activate(self):
        before=self.db.read_bytes()
        self.verified['private']=True
        self.assertEqual(owner.execute(self.db,self.plan)['writes'],0)
        self.assertEqual(self.db.read_bytes(),before)
        with self.assertRaisesRegex(ValueError,'public target'):owner.execute(self.db,self.plan,apply=True,receipt_path=self.receipt)
        self.assertFalse(self.receipt.exists())

    def test_activation_retry_and_selective_rollback_preserve_history(self):
        releases=self.rows('git_version_events')
        r=owner.execute(self.db,self.plan,apply=True,receipt_path=self.receipt)
        self.assertEqual(r['state'],'committed')
        self.assertEqual(owner.execute(self.db,self.plan,apply=True,receipt_path=self.receipt)['event_id'],r['event_id'])
        self.assertEqual(self.rows('git_version_events'),releases)
        self.assertEqual(self.rows('projects'),[(5,2,'NV.txt')])
        self.assertEqual(self.rows('repositories')[0][0],'R5')
        self.assertEqual(self.rows('repositories')[0][-1],'/runtime/keeper')
        self.assertEqual(self.rows('project_operations')[0][-2:],(0,'disabled'))
        def api(ep):
            return {'private':True,'id':12} if ep=='repos/example/old' else {'commit':{'sha':'a'*40}}
        with patch.object(owner,'gh_api',side_effect=api):
            self.assertEqual(owner.rollback(self.db,self.receipt)['state'],'rolled_back')
            self.assertEqual(owner.rollback(self.db,self.receipt)['state'],'rolled_back')
        self.assertEqual(self.rows('git_version_events'),releases)
        self.assertEqual(self.rows('repositories')[0][2],'/old')
        self.assertEqual(self.rows('project_operations')[0][3:5],('/old','manifest'))
        self.assertEqual(len(self.rows('git_history')),2)

    def test_stale_registry_and_changed_command_fail_without_cutover(self):
        with sqlite3.connect(self.db, factory=owner.store.ClosingConnection) as c:c.execute("UPDATE repositories SET remote_url='changed'")
        with self.assertRaisesRegex(ValueError,'state changed'):owner.execute(self.db,self.plan,apply=True,receipt_path=self.receipt)
        self.assertFalse(self.receipt.exists())

    def test_changed_binding_rolls_back_transaction(self):
        self.verified['manifest']['commands'][0]['source_digest']='changed'
        with self.assertRaisesRegex(ValueError,'definition changed'):owner.execute(self.db,self.plan,apply=True,receipt_path=self.receipt)
        self.assertEqual(self.rows('repositories')[0][2],'/old')
        self.assertEqual(len(self.rows('git_history')),0)

    def test_version_verification_uses_cutover_anchor_without_new_release(self):
        from ai import git_purity
        # The target is unrelated to the old release DAG. The explicit owner
        # audit supplies the new ancestry anchor while NV and releases persist.
        with sqlite3.connect(self.db, factory=owner.store.ClosingConnection) as c:
            c.execute('ALTER TABLE projects ADD COLUMN slug TEXT')
            c.execute("UPDATE projects SET slug='example'")
            c.execute("ALTER TABLE projects ADD COLUMN purificato INTEGER")
            c.execute("ALTER TABLE projects ADD COLUMN git_checked_at TEXT")
        owner.execute(self.db,self.plan,apply=True,receipt_path=self.receipt)
        calls=[]
        def api(ep, **options):
            calls.append((ep,options))
            if '/branches/' in ep:return {'commit':{'sha':'d'*40}}
            if '/compare/' in ep:return {'status':'ahead'}
            return {'default_branch':'main'}
        with patch.object(git_purity,'gh_api',side_effect=api), patch.object(git_purity,'published_nv',return_value=2), patch.object(git_purity.store,'resolve',return_value=[{'project_id':5,'git_version_source':'NV.txt','versione':2}]):
            self.assertEqual(git_purity.verify_integrated_version(self.db,5,'d'*40),2)
        self.assertTrue(any('/compare/'+('a'*40)+'...'+('d'*40)+'?per_page=1' in ep and options=={'paginate':False}
                            for ep,options in calls))
        self.assertEqual(len(self.rows('git_version_events')),1)

    def test_rollback_refuses_subsequent_release_or_command_change(self):
        owner.execute(self.db,self.plan,apply=True,receipt_path=self.receipt)
        with sqlite3.connect(self.db, factory=owner.store.ClosingConnection) as c:c.execute('UPDATE projects SET versione=3')
        with self.assertRaisesRegex(ValueError,'subsequent release'):owner.rollback(self.db,self.receipt)
        with sqlite3.connect(self.db, factory=owner.store.ClosingConnection) as c:
            c.execute('UPDATE projects SET versione=2')
            c.execute('UPDATE project_operations SET execution_allowed=1')
        with self.assertRaisesRegex(ValueError,'bindings changed'):owner.rollback(self.db,self.receipt)

if __name__=='__main__':unittest.main()
