"""Existing published history recovery: real Git evidence and isolated owner DB."""
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from io import StringIO
import json
from pathlib import Path
import sqlite3
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from ai import git_purity, nv_recovery as owner


class RecoveryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.repo = self.root / 'source'
        self.repo.mkdir()
        self.git('init', '-b', 'main')
        self.git('config', 'user.name', 'Fixture')
        self.git('config', 'user.email', 'fixture@example.invalid')
        self.git('remote', 'add', 'origin', 'https://github.com/example/updater')
        self.shas = {}
        for nv in range(1, 7):
            (self.repo / 'NV.txt').write_text(str(nv) + '\n')
            self.git('add', 'NV.txt')
            self.git('commit', '-m', 'NV ' + str(nv))
            self.shas[nv] = self.git('rev-parse', 'HEAD')
        # Same-NV commits must not create extra receipts.
        (self.repo / 'code.py').write_text('pass\n')
        self.git('add', 'code.py')
        self.git('commit', '-m', 'Same NV')
        self.head = self.git('rev-parse', 'HEAD')
        self.git('checkout', '-b', 'preserved', self.shas[2])
        (self.repo / 'private-local.txt').write_bytes(b'preserved user bytes\x00\xff')
        self.db = self.root / 'owner.sqlite'
        self.receipt = self.root / 'receipt.json'
        self.backups = self.root / 'backups'
        with sqlite3.connect(self.db, factory=owner.store.ClosingConnection) as c:
            c.executescript('''
            CREATE TABLE projects(project_id INTEGER PRIMARY KEY,versione INTEGER,git_version_source TEXT,purificato INTEGER,git_checked_at TEXT,git_fingerprint TEXT);
            CREATE TABLE repositories(repository_id TEXT PRIMARY KEY,project_id INTEGER REFERENCES projects,location TEXT,kind TEXT,branch TEXT,head TEXT,status TEXT,canonical INTEGER,repository_kind TEXT,host_id TEXT,worktree_path TEXT,remote_url TEXT,runtime_path TEXT);
            CREATE TABLE hosts(host_id TEXT PRIMARY KEY);
            CREATE TABLE prompt_codex(id INTEGER PRIMARY KEY,body TEXT);
            CREATE TABLE project_operations(operation_id INTEGER PRIMARY KEY,project_id INTEGER,execution_allowed INTEGER,definition TEXT);
            INSERT INTO projects VALUES(100,3,'NV.txt',1,'checked','fingerprint');
            INSERT INTO prompt_codex VALUES(224,'current explicit recovery decision');
            INSERT INTO project_operations VALUES(4,100,0,'unchanged authorization');
            ''')
            c.executescript(owner.store.SCHEMA)
            c.execute('INSERT INTO repositories VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)',
                      ('R100', 100, str(self.repo), 'local', 'preserved', self.shas[2],
                       'active', 1, 'local_worktree', None, str(self.repo),
                       'https://github.com/example/updater', '/untouched-runtime'))
            c.execute("INSERT INTO git_version_events VALUES(100,?,1,'baseline:R100','old-opaque')", ('e' * 40,))
            for nv in (1, 2, 3):
                c.execute("INSERT INTO git_version_events VALUES(100,?,?,'github:integrated-head','old')", (self.shas[nv], nv))
        self.metadata = {'id': 123, 'full_name': 'Example/Updater', 'private': True,
                         'default_branch': 'main', 'permissions': {'admin': True}}
        patcher = patch.object(owner, 'gh_api', side_effect=self.api)
        patcher.start(); self.addCleanup(patcher.stop)
        patcher = patch.object(owner, 'BACKUP_ROOT', self.backups)
        patcher.start(); self.addCleanup(patcher.stop)
        self.plan = owner.make_plan(self.db, 100, 'R100', self.repo, 'main', self.head, 6, 224)

    def git(self, *args):
        return subprocess.check_output(['git', '-C', str(self.repo), *args], stderr=subprocess.DEVNULL).decode().strip()

    def api(self, endpoint):
        if endpoint == 'repos/example/updater':
            return self.metadata
        if endpoint == 'repos/example/updater/branches/main':
            return {'commit': {'sha': self.head}}
        self.fail('Unexpected remote endpoint')

    def rows(self, table, db=None):
        with owner.store.connect(db or self.db, True) as c:
            return [dict(row) for row in c.execute('SELECT * FROM ' + table)]

    def apply(self, plan=None, **kwargs):
        plan = plan or self.plan
        return owner.execute(self.db, plan, apply=True, receipt_path=self.receipt,
                             expected_digest=owner.store.digest(plan), **kwargs)

    def test_native_chat_decision_preserves_recovery_without_pn(self):
        plan = owner.make_plan(self.db, 100, 'R100', self.repo, 'main', self.head, 6,
            decision_ref='codex://threads/feed0000-0000-4000-8000-000000000003')
        result = self.apply(plan)
        self.assertEqual(result['decision_ref'], plan['decision_ref'])
        self.assertIsNone(result['approval_prompt_id'])
        self.assertEqual(len(self.rows('prompt_codex')), 1)
        bad = deepcopy(plan)
        bad['decision_ref'] = 'arbitrary text'
        with self.assertRaises(ValueError):
            owner.execute(self.db, bad)

    def test_dry_run_is_read_only_with_complete_git_proof(self):
        before = self.db.read_bytes()
        result = owner.execute(self.db, self.plan)
        self.assertEqual(result['writes'], 0)
        self.assertEqual(result['reconstructed_events'], [{'sha': self.shas[n], 'version': n} for n in (4, 5, 6)])
        self.assertEqual(self.db.read_bytes(), before)
        self.assertFalse(self.backups.exists())
        self.assertFalse(self.receipt.exists())

    def test_recovery_backup_audit_and_retry_preserve_old_receipts_and_checkout(self):
        old_receipts = self.rows('git_version_events')
        checkout = owner._checkout(self.repo)
        operations = self.rows('project_operations')
        prompts = self.rows('prompt_codex')
        started = owner.store.utc()
        result = self.apply()
        self.assertLessEqual(started, result['observed_at'])
        self.assertLessEqual(result['observed_at'], owner.store.utc())
        self.assertEqual(result['status'], 'RECONCILED')
        self.assertEqual(self.rows('git_version_events', result['backup']), old_receipts)
        self.assertEqual(self.rows('projects', result['backup'])[0]['versione'], 3)
        self.assertEqual(Path(result['backup']).stat().st_mode & 0o777, 0o600)
        self.assertEqual(owner._checkout(self.repo), checkout)
        self.assertEqual((self.repo / 'private-local.txt').read_bytes(), b'preserved user bytes\x00\xff')
        self.assertEqual(self.rows('project_operations'), operations)
        self.assertEqual(self.rows('prompt_codex'), prompts)
        self.assertEqual(self.rows('projects')[0]['versione'], 6)
        self.assertIsNone(self.rows('projects')[0]['purificato'])
        after = self.rows('repositories')[0]
        expected = {**self.plan['before']['repository'], 'head': self.head, 'branch': 'main'}
        self.assertEqual(after, expected)
        new = self.rows('git_version_events')
        self.assertEqual(new[:4], old_receipts)
        self.assertEqual([r['version'] for r in new[4:]], [4, 5, 6])
        self.assertTrue(all(r['source'] == owner.RECEIPT_SOURCE and r['observed_at'] == result['observed_at'] for r in new[4:]))
        self.assertFalse(result['original_PR_approvals_or_release_dates_asserted'])
        self.assertEqual(json.loads(self.rows('git_history')[0]['command_json']), owner.private_json(self.receipt))
        self.assertEqual(self.apply()['writes'], 0)
        self.assertEqual(len(list(self.backups.iterdir())), 1)
        self.assertEqual(len(self.rows('git_history')), 1)
        self.assertEqual(self.rows('git_version_events'), new)
        with owner.store.writer(self.db) as c:
            with self.assertRaises(sqlite3.IntegrityError):
                c.execute('DELETE FROM git_history')

    def test_private_receipt_write_failure_recovers_from_committed_audit(self):
        with patch.object(owner, 'private_json', side_effect=OSError('fixture disk failure')):
            with self.assertRaises(OSError):
                self.apply()
        self.assertEqual(self.rows('projects')[0]['versione'], 6)
        self.assertFalse(self.receipt.exists())
        self.assertTrue(self.apply()['idempotent'])
        self.assertEqual(len(list(self.backups.iterdir())), 1)
        self.assertEqual(owner.private_json(self.receipt)['status'], 'RECONCILED')

    def test_concurrent_exact_replay_is_idempotent(self):
        # Both requests enter the owner transaction, serializing on its native lock.
        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(lambda _: self.apply(), range(2)))
        self.assertEqual(sum(not r['idempotent'] for r in results), 1)
        self.assertEqual(len(self.rows('git_history')), 1)
        self.assertEqual(len(list(self.backups.iterdir())), 1)

    def test_stale_identity_line_head_status_version_and_receipts_fail_closed(self):
        mutations = [
            ("UPDATE repositories SET repository_id='different'", ()),
            ("UPDATE repositories SET remote_url='https://github.com/example/other'", ()),
            ("UPDATE repositories SET branch='other'", ()),
            ("UPDATE repositories SET head=?", ('a' * 40,)),
            ("UPDATE repositories SET status='archived'", ()),
            ("UPDATE projects SET versione=4", ()),
            ("UPDATE git_version_events SET observed_at='changed'", ())]
        original = self.db.read_bytes()
        for sql, args in mutations:
            with self.subTest(sql=sql):
                self.db.write_bytes(original)
                with owner.store.writer(self.db) as c:
                    c.execute(sql, args)
                before = self.db.read_bytes()
                with self.assertRaises(ValueError):
                    self.apply()
                self.assertEqual(self.db.read_bytes(), before)
                self.assertFalse(self.backups.exists())

    def test_remote_changes_at_final_proof_leave_no_registry_writes(self):
        before = self.db.read_bytes()
        original = owner._backup
        def backup_then_changed(path):
            result = original(path)
            self.head = 'f' * 40
            return result
        with patch.object(owner, '_backup', side_effect=backup_then_changed):
            with self.assertRaisesRegex(ValueError, 'HEAD changed'):
                self.apply()
        self.assertEqual(self.db.read_bytes(), before)
        self.assertEqual(len(self.rows('git_history')), 0)
        self.assertEqual(len(list(self.backups.iterdir())), 1)

    def test_missing_gap_regression_invalid_and_competing_nv_fail(self):
        original_head = self.head
        self.git('checkout', 'main')
        for payload in (None, b'8\n', b'2\n', b'06\n', b'6'):
            with self.subTest(payload=payload):
                if payload is None:
                    self.git('rm', 'NV.txt')
                else:
                    (self.repo / 'NV.txt').write_bytes(payload)
                    self.git('add', 'NV.txt')
                self.git('commit', '-m', 'Invalid history')
                self.head = self.git('rev-parse', 'HEAD')
                bad = deepcopy(self.plan)
                bad['target']['head'] = self.head
                with self.assertRaises(ValueError):
                    owner.execute(self.db, bad)
                # Restore via a new disposable fixture branch; no protected checkout.
                self.git('checkout', '-B', 'main', original_head)
        (self.repo / 'version.txt').write_text('6\n')
        self.git('add', 'version.txt'); self.git('commit', '-m', 'Competing NV')
        self.head = self.git('rev-parse', 'HEAD')
        bad = deepcopy(self.plan); bad['target']['head'] = self.head
        with self.assertRaisesRegex(ValueError, 'competing'):
            owner.execute(self.db, bad)
        self.assertEqual(len(self.rows('git_history')), 0)

    def test_nonancestor_and_unverified_anchor_fail(self):
        for key in ('head', 'anchor'):
            with self.subTest(key=key):
                bad = deepcopy(self.plan)
                if key == 'head':
                    bad['before']['repository']['head'] = 'f' * 40
                else:
                    bad['before']['receipts'] = [r for r in bad['before']['receipts'] if r['version'] != 3]
                with self.assertRaisesRegex(ValueError, 'ancestor|anchor'):
                    owner.execute(self.db, bad)

    def test_invalid_intermediate_history_cannot_hide_behind_valid_target_nv(self):
        self.git('checkout', '-b', 'bad-history', self.shas[3])
        for nv in (5, 6):
            (self.repo / 'NV.txt').write_text(str(nv) + '\n')
            self.git('add', 'NV.txt'); self.git('commit', '-m', 'Skipped NV')
        self.head = self.git('rev-parse', 'HEAD')
        bad = deepcopy(self.plan); bad['target']['head'] = self.head
        self.git('checkout', 'preserved')
        with self.assertRaisesRegex(ValueError, 'gap or regression'):
            owner.execute(self.db, bad)
        self.assertFalse(self.backups.exists())

    def test_git_replace_cannot_forge_nv_evidence(self):
        self.git('replace', self.shas[4], self.shas[6])
        self.head = self.shas[4]
        bad = deepcopy(self.plan); bad['target']['head'] = self.head
        with self.assertRaisesRegex(ValueError, 'target NV mismatch'):
            owner.execute(self.db, bad)
        self.assertFalse(self.backups.exists())

    def test_missing_decision_and_late_audit_failure_leave_no_partial_registry(self):
        bad = deepcopy(self.plan); bad['approval_prompt_id'] = 999
        with self.assertRaisesRegex(ValueError, 'decision prompt'):
            self.apply(bad)
        with owner.store.writer(self.db) as c:
            c.execute("CREATE TRIGGER fail_audit BEFORE INSERT ON git_history BEGIN SELECT RAISE(ABORT,'fixture audit failure'); END")
        before = self.db.read_bytes()
        with self.assertRaisesRegex(sqlite3.IntegrityError, 'audit failure'):
            self.apply()
        self.assertEqual(self.db.read_bytes(), before)
        self.assertEqual(len(self.rows('git_version_events')), 4)
        self.assertFalse(self.receipt.exists())

    def test_digest_private_custody_and_conflicting_receipt_fail_before_writes(self):
        with self.assertRaisesRegex(ValueError, 'digest'):
            owner.execute(self.db, self.plan, apply=True, receipt_path=self.receipt)
        owner.private_json(self.receipt, {'plan_sha256': 'other'})
        with self.assertRaisesRegex(ValueError, 'conflict'):
            self.apply()
        self.receipt.chmod(0o644)
        with self.assertRaisesRegex(ValueError, 'custody'):
            owner.private_json(self.receipt)
        self.assertFalse(self.backups.exists())

    def test_changed_remote_identity_and_checkout_are_rejected(self):
        for field, value in (('id', 124), ('full_name', 'Example/Other'), ('private', False),
                             ('default_branch', 'other'), ('permissions', {})):
            with self.subTest(field=field):
                old = self.metadata[field]; self.metadata[field] = value
                with self.assertRaises(ValueError):
                    owner.execute(self.db, self.plan)
                self.metadata[field] = old
        self.git('remote', 'set-url', 'origin', 'https://github.com/example/other')
        with self.assertRaisesRegex(ValueError, 'origin'):
            owner.execute(self.db, self.plan)

    def test_cli_plan_and_apply_require_exact_reviewed_digest(self):
        plan_path = self.root / 'plan.json'
        args = ['git-purity', '--db', str(self.db), 'version-recovery-plan', '--project-id', '100',
                '--repository-id', 'R100', '--verification-repo', str(self.repo), '--branch', 'main',
                '--sha', self.head, '--version', '6', '--approval-prompt-id', '224', '--recovery-plan', str(plan_path)]
        with patch('sys.stdout', new_callable=StringIO) as out:
            self.assertEqual(git_purity.dispatch(args), 0)
            digest = json.loads(out.getvalue())['plan_sha256']
        self.assertEqual(owner.private_json(plan_path), self.plan)
        args = ['git-purity', '--db', str(self.db), 'version-recovery', '--recovery-plan', str(plan_path),
                '--apply', '--receipt', str(self.receipt)]
        with patch('sys.stderr', new_callable=StringIO):
            self.assertEqual(git_purity.dispatch(args), 2)
        with patch('sys.stdout', new_callable=StringIO) as out:
            self.assertEqual(git_purity.dispatch(args + ['--expect-plan-sha256', digest]), 0)
            result = json.loads(out.getvalue())
        self.assertEqual(result['status'], 'RECONCILED')
        self.assertNotIn('before', result)
        self.assertNotIn('backup', result)


if __name__ == '__main__':
    unittest.main()
