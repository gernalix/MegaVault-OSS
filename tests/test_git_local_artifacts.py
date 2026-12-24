import hashlib
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import types
import unittest
from unittest.mock import patch

from ai import git_local_artifacts as artifacts
from tests import test_git_purify_engine as fixtures


class EnvironmentPreservationTests(unittest.TestCase):
    def setUp(self):
        self.f=fixtures.EngineTests();self.f.setUp();self.addCleanup(self.f.doCleanups)
        self.repo=self.f.repo;self.source=self.repo/'.venv'
        self.source.mkdir();(self.source/'pyvenv.cfg').write_text('home = /usr/bin\n')
        (self.source/'original-data').write_bytes(b'preserve this original')
        (self.source/'python-link').symlink_to('/usr/bin/python3')
        (self.repo/'.gitignore').write_text('.venv/\n');self.f.g('add','.gitignore');self.f.g('commit','-qm','ignore old environment')
        self.f.writer.STATE_ROOT=self.f.root/'state'
        self.f.writer._operation_in_progress=lambda repo:False
        self.scope=self.f.scope;self.scope.path=self.f.root/'registry.sqlite'
        self.scope.project_id=1;self.scope.expected={'host_id':'H1'}
        with sqlite3.connect(self.scope.path) as c:
            c.execute('CREATE TABLE services(project_id,host_id,name,unit,scope)')
            c.execute("INSERT INTO services VALUES(1,'H1','consumer.service','consumer.service','user')")
        gc=types.SimpleNamespace(worktree_snapshot=self.snapshot)
        self.module=patch.dict(sys.modules,{'repo_gc':gc});self.module.start();self.addCleanup(self.module.stop)
        self.consumers={'consumer.service':'reviewed-command'}

    def snapshot(self,root):
        return {p.relative_to(root).as_posix():os.readlink(p) if p.is_symlink() else p.read_bytes().hex()
                for p in Path(root).rglob('*') if p.is_file() or p.is_symlink()}

    def review(self):
        value={'artifact':'.venv','repository':str(self.repo),'expected_head':self.f.g('rev-parse','HEAD'),
               'fingerprint':hashlib.sha256(json.dumps(self.snapshot(self.source),sort_keys=True).encode()).hexdigest(),
               'consumers':self.consumers,'chat_id':'feed0000-0000-4000-8000-000000000001',
               'reason':'Reviewed unused environment; all registered consumers use global Python.'}
        path=self.f.root/'review.json';path.write_text(json.dumps(value));return path

    def test_complete_original_and_symlink_are_preserved_and_retry_is_idempotent(self):
        review=self.review()
        with patch.object(artifacts,'consumer_fingerprints',return_value=self.consumers):
            result=artifacts.preserve_reviewed_environment(self.repo,review,scope_guard=self.scope)
            self.assertEqual(artifacts.preserve_reviewed_environment(self.repo,review,scope_guard=self.scope),result)
        self.assertFalse(self.source.exists());original=Path(result['original'])
        self.assertEqual((original/'original-data').read_bytes(),b'preserve this original')
        self.assertTrue((original/'python-link').is_symlink())
        self.assertEqual(os.readlink(original/'python-link'),'/usr/bin/python3')
        self.assertEqual(Path(result['preservation']).stat().st_mode&0o777,0o700)
        self.assertEqual(self.f.g('status','--porcelain'),'')

    def test_changed_files_or_consumers_refuse_relocation(self):
        review=self.review();(self.source/'original-data').write_bytes(b'new valid work')
        with patch.object(artifacts,'consumer_fingerprints',return_value=self.consumers):
            with self.assertRaisesRegex(ValueError,'files changed'):
                artifacts.preserve_reviewed_environment(self.repo,review,scope_guard=self.scope)
        self.assertTrue(self.source.is_dir())
        review=self.review()
        with patch.object(artifacts,'consumer_fingerprints',return_value={'new.service':'changed'}):
            with self.assertRaisesRegex(ValueError,'consumers changed'):
                artifacts.preserve_reviewed_environment(self.repo,review,scope_guard=self.scope)
        self.assertEqual((self.source/'original-data').read_bytes(),b'new valid work')
        with patch.object(artifacts,'consumer_fingerprints',side_effect=[self.consumers,{'new.service':'changed'}]):
            with self.assertRaisesRegex(ValueError,'consumers changed during preservation'):
                artifacts.preserve_reviewed_environment(self.repo,review,scope_guard=self.scope)
        self.assertTrue(self.source.is_dir())

    def test_tracked_environment_requires_source_reconciliation(self):
        self.f.g('add','-f','.venv/pyvenv.cfg');self.f.g('commit','-qm','tracked source')
        with patch.object(artifacts,'consumer_fingerprints',return_value=self.consumers):
            with self.assertRaisesRegex(ValueError,'tracked environment'):
                artifacts.preserve_reviewed_environment(self.repo,self.review(),scope_guard=self.scope)
        self.assertTrue(self.source.is_dir())

    def test_live_unit_inventory_requires_global_python_and_verified_running_pid(self):
        base='LoadState=loaded\nActiveState=inactive\nMainPID=0\nExecStart=/usr/bin/python3 -m app\n'
        with patch.object(artifacts.subprocess,'run',return_value=subprocess.CompletedProcess([],0,base,'')):
            self.assertEqual(set(artifacts.consumer_fingerprints(self.scope)),{'consumer.service'})
        for output in (base.replace('-m app',str(Path("/", "home", "fixture", ".venv", "bin", "app"))),base.replace('inactive','active')):
            with patch.object(artifacts.subprocess,'run',return_value=subprocess.CompletedProcess([],0,output,'')):
                with self.assertRaises(ValueError):artifacts.consumer_fingerprints(self.scope)

    def test_nonignored_local_source_is_never_hidden_by_environment_preservation(self):
        (self.repo/'.gitignore').write_text('.venv/pyvenv.cfg\n')
        self.f.g('add','.gitignore');self.f.g('commit','-qm','local source is not an artifact')
        with patch.object(artifacts,'consumer_fingerprints',return_value=self.consumers):
            with self.assertRaisesRegex(ValueError,'source reconciliation'):
                artifacts.preserve_reviewed_environment(self.repo,self.review(),scope_guard=self.scope)
        self.assertEqual((self.source/'original-data').read_bytes(),b'preserve this original')
