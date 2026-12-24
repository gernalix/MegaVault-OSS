"""Full read-only owner preflight, real disposable Git graph, synthetic API."""
import copy
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from ai import repository_cutover as owner


class PrivateMergeIdentityTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name)
        self.root = self.base / 'checkout'
        self.root.mkdir()
        self.env = dict(os.environ, GIT_AUTHOR_NAME='Source review',
                        GIT_AUTHOR_EMAIL='release@example.invalid',
                        GIT_COMMITTER_NAME='Source review',
                        GIT_COMMITTER_EMAIL='release@example.invalid',
                        GIT_CONFIG_NOSYSTEM='1', GIT_CONFIG_GLOBAL=os.devnull)
        self.git('init', '-b', 'main')
        self.git('config', 'commit.gpgsign', 'false')
        (self.root / 'NV.txt').write_text('2\n')
        self.git('add', '.')
        self.git('commit', '-m', 'Synthetic root')
        self.main = self.git('rev-parse', 'HEAD')
        self.git('switch', '-c', 'task/change')
        (self.root / 'code.py').write_text('VALUE = 1\n')
        self.git('add', '.')
        self.git('commit', '-m', 'Synthetic task')
        self.head = self.git('rev-parse', 'HEAD')
        self.git('switch', 'main')
        self.git('remote', 'add', 'origin', 'https://github.com/example/new.git')
        self.git('update-ref', 'refs/remotes/origin/main', self.main)
        self.git('config', 'branch.main.remote', 'origin')
        self.git('config', 'branch.main.merge', 'refs/heads/main')
        self.merge = self.make_merge()
        self.refs = {'refs/heads/main': self.main, 'refs/heads/task/change': self.head,
                     'refs/pull/7/head': self.head, 'refs/pull/7/merge': self.merge}
        self.metadata = {'id': 123, 'full_name': 'example/new', 'private': True,
                         'fork': False, 'is_template': False, 'default_branch': 'main',
                         'permissions': {'admin': True},
                         'owner': {'id': 42, 'login': 'example', 'type': 'User'},
                         'temp_clone_token': 'SYNTHETIC_DISCARD_ONLY'}
        side = lambda ref, sha: {'ref': ref, 'sha': sha, 'repo': copy.deepcopy(self.metadata)}
        self.pull = {'number': 7, 'state': 'open', 'merged': False, 'mergeable': True,
                     'merge_commit_sha': self.merge, 'head': side('task/change', self.head),
                     'base': side('main', self.main)}
        self.commit = {'sha': self.merge, 'parents': [{'sha': self.main}, {'sha': self.head}],
                       'author': {'id': 42, 'login': 'example'},
                       'committer': {'id': 43, 'login': 'web-flow'},
                       'commit': {'author': {'name': 'example', 'email': '42+example@users.noreply.github.com'},
                                  'committer': {'name': 'GitHub', 'email': '@'.join(('noreply','github.com'))},
                                  'message': f'Merge {self.head} into {self.main}',
                                  'verification': {'verified': True, 'reason': 'valid',
                                                   'signature': 'synthetic-fixture', 'payload': 'synthetic-fixture'}}}
        manifest = self.base / 'commands.json'
        manifest.write_text(json.dumps({'contract_version': 'megavault.command/v1',
            'project_id': 5, 'owner': 'Example', 'commands': [{
                'key': 'inspect', 'host_scope': 'local', 'entrypoint': 'python3',
                'argv': ['inspect.py'], 'input_schema': {'type': 'object', 'properties': {},
                    'required': [], 'additionalProperties': False}, 'working_directory': '.',
                'prerequisites': ['Python'], 'timeout_seconds': 30, 'idempotency': 'read_only',
                'risk': 'low', 'state': 'enabled', 'description': 'Inspect synthetic state.'}]}))
        digest = owner.load_manifest(manifest)['commands'][0]['source_digest']
        self.db = self.base / 'state.sqlite'
        with sqlite3.connect(self.db, factory=owner.store.ClosingConnection) as conn:
            conn.executescript('''
              CREATE TABLE projects(project_id INTEGER PRIMARY KEY,versione INTEGER,git_version_source TEXT);
              CREATE TABLE repositories(repository_id TEXT PRIMARY KEY,project_id INTEGER,canonical INTEGER,remote_url TEXT,branch TEXT);
              CREATE TABLE project_operations(project_id INTEGER,operation TEXT,source_digest TEXT);
              INSERT INTO projects VALUES(5,2,'NV.txt');
              INSERT INTO repositories VALUES('R5',5,1,'https://github.com/example/old','main');
            ''')
            conn.execute('INSERT INTO project_operations VALUES(5,?,?)', ('inspect', digest))
            conn.row_factory = sqlite3.Row
            before = dict(conn.execute('SELECT * FROM repositories').fetchone())
        self.plan = {'project_id': 5, 'version': 2, 'before': before,
                     'after': {'github_id': 123, 'worktree_path': str(self.root),
                               'remote_url': 'https://github.com/example/new', 'branch': 'main',
                               'head': self.main, 'tree': self.git('rev-parse', 'HEAD^{tree}'),
                               'advertised_refs': self.refs},
                     'source_main': 'c' * 40, 'preservation': [{'repo': 'example/old', 'github_id': 12}],
                     'private_manifest': str(manifest),
                     'github_generated_pr_merge': {'repository_id': 123, 'repository': 'example/new',
                         'pull_number': 7, 'ref': 'refs/pull/7/merge', 'head_ref': 'task/change',
                         'head_sha': self.head, 'base_ref': 'main', 'base_sha': self.main, 'merge_sha': self.merge}}
        self.refresh_objects()
        self.calls = []
        real_git = owner._git
        def observed_git(root, *args):
            if args == ('ls-remote', '--refs', 'origin'):
                return '\n'.join(sha + '\t' + ref for ref, sha in self.refs.items())
            return real_git(root, *args)
        self.addCleanup(patch.stopall)
        patch.object(owner, '_git', side_effect=observed_git).start()
        self.api_mock = patch.object(owner, 'gh_api', side_effect=self.api).start()

    def git(self, *args, env=None, data=None):
        result = subprocess.run(['git', '-C', str(self.root), *args], input=data,
                                env=env or self.env, text=True, capture_output=True, check=True)
        return result.stdout.strip()

    def make_merge(self, name='example'):
        message = f'Merge {self.head} into {self.main}'
        env = dict(self.env, GIT_AUTHOR_NAME=name,
                   GIT_AUTHOR_EMAIL='42+example@users.noreply.github.com',
                   GIT_COMMITTER_NAME='GitHub', GIT_COMMITTER_EMAIL='@'.join(('noreply','github.com')))
        sha = self.git('commit-tree', self.git('rev-parse', self.head + '^{tree}'),
                       '-p', self.main, '-p', self.head, '-m', message, env=env)
        self.git('update-ref', 'refs/pull/7/head', self.head)
        self.git('update-ref', 'refs/pull/7/merge', sha)
        return sha

    def refresh_objects(self):
        self.plan['clean_object_ids'] = sorted(row.split()[0] for row in self.git(
            'rev-list', '--objects', '--all').splitlines())

    def api(self, path):
        self.calls.append(path)
        if path == 'repos/example/new':
            return copy.deepcopy(self.metadata)
        if path == 'repos/example/old':
            return {'id': 12, 'private': True}
        if path == 'repos/example/old/branches/main':
            return {'commit': {'sha': 'c' * 40}}
        if path == 'repos/example/new/branches/main':
            return {'commit': {'sha': self.refs['refs/heads/main']}}
        if path == 'repos/example/new/pulls/7':
            return copy.deepcopy(self.pull)
        if path == 'repos/example/new/commits/' + self.merge:
            return copy.deepcopy(self.commit)
        if path == 'users/web-flow':
            return {'id': 43, 'login': 'web-flow'}
        raise AssertionError('Unexpected API endpoint')

    def preflight(self):
        before = self.db.read_bytes()
        result = owner.execute(self.db, self.plan)
        self.assertEqual(self.db.read_bytes(), before)
        return result

    def test_current_private_server_generated_merge_readonly_preflight(self):
        result = self.preflight()
        self.assertEqual(result['status'], 'PREPARED')
        self.assertEqual(result['writes'], 0)
        self.assertEqual(result['identity_verification'], 'github-generated-private-pr-merge-v1')
        self.assertEqual(self.calls.count('repos/example/new/pulls/7'), 2)
        self.assertNotIn('SYNTHETIC_DISCARD_ONLY', repr(result))

    def test_optin_required_and_caller_proof_is_not_accepted(self):
        binding = self.plan.pop('github_generated_pr_merge')
        with self.assertRaisesRegex(ValueError, 'public Git identity'):
            self.preflight()
        self.plan['github_generated_pr_merge'] = {**binding, 'proof': self.commit}
        with self.assertRaisesRegex(ValueError, 'binding required'):
            self.preflight()

    def test_redacted_source_without_generated_metadata_remains_valid(self):
        del self.plan['github_generated_pr_merge']
        self.git('update-ref', '-d', 'refs/pull/7/merge')
        del self.refs['refs/pull/7/merge']
        self.refresh_objects()
        self.assertEqual(self.preflight()['identity_verification'], 'redacted-source-v1')
        self.assertNotIn('users/web-flow', self.calls)

    def test_non_private_target_does_not_gain_an_identity_exception(self):
        self.public_fixture()
        with self.assertRaisesRegex(ValueError, 'private GitHub PR merge'):
            self.preflight()

    def test_private_profile_personal_email_or_unverified_generator_rejected(self):
        changes = [('author', 'name', 'Private Profile'), ('author', 'email', 'person@example.invalid'),
                   ('committer', 'name', 'Other generator'), ('committer', 'email', 'bot@users.noreply.github.com'),
                   ('verification', 'verified', False), ('verification', 'reason', 'unknown_key'),
                   ('verification', 'signature', ''), ('verification', 'payload', '')]
        for role, field, value in changes:
            with self.subTest(role=role, field=field):
                original = copy.deepcopy(self.commit)
                self.commit['commit'][role][field] = value
                with self.assertRaisesRegex(ValueError, 'identity/provenance'):
                    self.preflight()
                self.commit = original

    def test_missing_api_proof_or_different_account_is_rejected(self):
        for path in ['repos/example/new/pulls/7', 'repos/example/new/commits/' + self.merge, 'users/web-flow']:
            with self.subTest(path=path):
                self.api_mock.side_effect = lambda p: None if p == path else self.api(p)
                with self.assertRaises(ValueError):
                    self.preflight()
        self.api_mock.side_effect = self.api
        self.commit['committer']['id'] = 999
        with self.assertRaisesRegex(ValueError, 'identity/provenance'):
            self.preflight()

    def test_server_pr_head_base_repo_ref_or_merge_change_rejected(self):
        for side, field, value in [('head', 'sha', 'd' * 40), ('base', 'sha', 'd' * 40),
                                   ('head', 'ref', 'task/other'), ('base', 'ref', 'other')]:
            with self.subTest(side=side, field=field):
                old = copy.deepcopy(self.pull)
                self.pull[side][field] = value
                with self.assertRaises(ValueError):
                    self.preflight()
                self.pull = old
        self.pull['head']['repo']['id'] = 999
        with self.assertRaisesRegex(ValueError, 'repository identity'):
            self.preflight()

    def test_api_or_ref_change_during_verification_rejected(self):
        def racing(path):
            if path == 'repos/example/new/pulls/7' and path in self.calls:
                self.pull['merge_commit_sha'] = 'd' * 40
            return self.api(path)
        self.api_mock.side_effect = racing
        with self.assertRaisesRegex(ValueError, 'proof changed'):
            self.preflight()

    def test_ref_race_after_identity_check_rejected(self):
        real_load = owner.load_manifest
        def racing(path):
            self.refs['refs/pull/7/merge'] = 'd' * 40
            return real_load(path)
        with patch.object(owner, 'load_manifest', side_effect=racing):
            with self.assertRaisesRegex(ValueError, 'refs changed'):
                self.preflight()

    def test_origin_race_after_identity_check_rejected(self):
        real_load = owner.load_manifest
        def racing(path):
            self.git('remote', 'set-url', 'origin', 'https://github.com/example/other')
            return real_load(path)
        with patch.object(owner, 'load_manifest', side_effect=racing):
            with self.assertRaisesRegex(ValueError, 'local proof changed'):
                self.preflight()

    def test_same_noreply_identity_on_forged_source_commit_is_rejected(self):
        self.git('switch', '-c', 'task/forged')
        env = dict(self.env, GIT_AUTHOR_NAME='example',
                   GIT_AUTHOR_EMAIL='42+example@users.noreply.github.com',
                   GIT_COMMITTER_NAME='GitHub', GIT_COMMITTER_EMAIL='@'.join(('noreply','github.com')))
        self.git('commit', '--allow-empty', '-m', 'Forged normal source commit', env=env)
        self.refs['refs/heads/task/forged'] = self.git('rev-parse', 'HEAD')
        self.git('switch', 'main')
        self.refresh_objects()
        with self.assertRaisesRegex(ValueError, 'public Git identity'):
            self.preflight()

    def test_synthetic_merge_copied_to_source_branch_is_rejected(self):
        self.git('branch', 'task/copied', self.merge)
        self.refs['refs/heads/task/copied'] = self.merge
        with self.assertRaisesRegex(ValueError, 'reachable from source'):
            self.preflight()

    def test_stale_canonical_row_still_blocks_full_readonly_preflight(self):
        with sqlite3.connect(self.db, factory=owner.store.ClosingConnection) as conn:
            conn.execute("UPDATE repositories SET remote_url='changed'")
        with self.assertRaisesRegex(ValueError, 'canonical repository state changed'):
            self.preflight()

    def test_private_preflight_never_authorizes_activation(self):
        with self.assertRaisesRegex(ValueError, 'public target required'):
            owner.execute(self.db, self.plan, apply=True, receipt_path=self.base / 'receipt.json')
        self.assertFalse((self.base / 'receipt.json').exists())

    def post_merge(self):
        self.git('merge', '--ff-only', self.head)
        self.git('update-ref', 'refs/remotes/origin/main', self.head)
        self.refs['refs/heads/main'] = self.head
        # Only the server advertisement disappears. The historical local ref
        # and object remain exactly intact throughout every lifecycle test.
        del self.refs['refs/pull/7/merge']
        self.pull.update(state='closed', merged=True, mergeable=None,
                         merged_at='2026-01-01T00:00:00Z', merge_commit_sha=self.head)
        self.plan['after'].update(head=self.head, tree=self.git('rev-parse', 'HEAD^{tree}'))
        self.commit['commit']['tree'] = {'sha': self.plan['after']['tree']}
        self.refresh_objects()

    def public_fixture(self):
        self.metadata['private'] = False
        for side in ('base', 'head'):
            self.pull[side]['repo']['private'] = False

    def test_entire_open_private_merged_retained_history_public_preflight_cycle(self):
        self.assertEqual(self.preflight()['identity_verification'], 'github-generated-private-pr-merge-v1')
        self.post_merge()
        self.assertEqual(self.preflight()['identity_verification'], 'github-generated-merged-pr-metadata-v1')
        self.assertEqual(self.git('rev-parse', 'refs/pull/7/merge'), self.merge)
        self.assertNotIn('refs/pull/7/merge', self.refs)
        self.public_fixture()
        result = self.preflight()
        self.assertFalse(result['target_private'])
        self.assertEqual(result['writes'], 0)
        self.assertEqual(self.git('rev-parse', 'refs/pull/7/merge'), self.merge)

    def test_merged_fake_state_wrong_head_base_or_unreviewed_tree_rejected(self):
        self.post_merge()
        original = copy.deepcopy(self.pull)
        for field, value in [('merged', False), ('state', 'open'), ('merged_at', None),
                              ('merge_commit_sha', 'd' * 40)]:
            with self.subTest(field=field):
                self.pull[field] = value
                with self.assertRaises(ValueError):self.preflight()
                self.pull = copy.deepcopy(original)
        self.commit['commit']['tree']['sha'] = 'd' * 40
        with self.assertRaisesRegex(ValueError, 'tree/ref binding'):self.preflight()

    def test_merged_historical_signature_or_personal_identity_still_rejected(self):
        self.post_merge()
        original = copy.deepcopy(self.commit)
        for role, field, value in [('author', 'name', 'Private Profile'),
                                    ('author', 'email', 'person@example.invalid'),
                                    ('verification', 'verified', False)]:
            with self.subTest(role=role, field=field):
                self.commit['commit'][role][field] = value
                with self.assertRaisesRegex(ValueError, 'identity/provenance'):self.preflight()
                self.commit = copy.deepcopy(original)

    def test_historical_remote_object_missing_is_not_replaced_by_caller_proof(self):
        self.post_merge()
        endpoint = 'repos/example/new/commits/' + self.merge
        self.api_mock.side_effect = lambda p: None if p == endpoint else self.api(p)
        with self.assertRaisesRegex(ValueError, 'provenance unavailable'):self.preflight()

    def test_merged_remote_main_advance_or_wrong_local_historical_ref_rejected(self):
        self.post_merge()
        self.refs['refs/heads/main'] = 'd' * 40
        with self.assertRaisesRegex(ValueError, 'target HEAD changed'):self.preflight()
        self.refs['refs/heads/main'] = self.head
        # A changed local cache must not be accepted even if the signed server
        # object and current PR still describe a previously valid binding.
        self.git('update-ref', 'refs/pull/7/merge', self.head)
        self.refresh_objects()
        with self.assertRaisesRegex(ValueError, 'tree/ref binding'):self.preflight()

    def test_merged_foreign_repo_and_forged_source_are_rejected(self):
        self.post_merge()
        self.pull['base']['repo']['id'] = 999
        with self.assertRaisesRegex(ValueError, 'repository identity'):self.preflight()
        self.pull['base']['repo']['id'] = 123
        self.test_same_noreply_identity_on_forged_source_commit_is_rejected()

    def test_merged_lifecycle_or_visibility_race_rejected(self):
        self.post_merge()
        def racing(path):
            if path == 'repos/example/new/pulls/7' and path in self.calls:
                self.pull['merged_at'] = '2026-01-02T00:00:00Z'
            return self.api(path)
        self.api_mock.side_effect = racing
        with self.assertRaisesRegex(ValueError, 'lifecycle proof changed'):self.preflight()

    def test_public_fixture_cutover_rejects_main_race_under_owner_writer(self):
        self.post_merge()
        self.public_fixture()
        before = self.db.read_bytes()
        def racing(path):
            if path == 'repos/example/new' and self.calls.count(path) == 2:
                self.refs['refs/heads/main'] = 'd' * 40
            return self.api(path)
        self.api_mock.side_effect = racing
        with self.assertRaisesRegex(ValueError, 'target HEAD changed'):
            owner.execute(self.db, self.plan, apply=True, receipt_path=self.base/'receipt.json')
        self.assertEqual(self.db.read_bytes(), before)
        self.assertFalse((self.base/'receipt.json').exists())

    def test_public_fixture_cutover_rechecks_under_owner_writer_and_preserves_release(self):
        self.post_merge()
        self.public_fixture()
        with sqlite3.connect(self.db, factory=owner.store.ClosingConnection) as conn:
            for name, value in {'location':'/old','kind':'git','head':'old','status':'active',
                                'repository_kind':'git','host_id':'local','worktree_path':'/old',
                                'runtime_path':'/runtime/synthetic'}.items():
                conn.execute('ALTER TABLE repositories ADD COLUMN ' + name + ' TEXT')
                conn.execute('UPDATE repositories SET ' + name + '=?', (value,))
            for name, declaration, value in [('operation_id','INTEGER',3), ('workdir','TEXT','/old'),
                 ('source_ref','TEXT','manifest'), ('execution_allowed','INTEGER',0),
                 ('enabled_status','TEXT','disabled')]:
                conn.execute('ALTER TABLE project_operations ADD COLUMN ' + name + ' ' + declaration)
                conn.execute('UPDATE project_operations SET ' + name + '=?', (value,))
            conn.executescript('''
              CREATE TABLE git_history(event_id TEXT PRIMARY KEY,timestamp_utc TEXT,project_id INTEGER,
              repository_id TEXT,actor TEXT,command_json TEXT,exit_code INTEGER,initial_head TEXT,
              final_head TEXT,origin TEXT,coverage TEXT);
              CREATE TABLE git_version_events(project_id INTEGER,sha TEXT,version INTEGER);
              INSERT INTO git_version_events VALUES(5,'synthetic-release',2);
            ''')
            conn.row_factory = sqlite3.Row
            self.plan['before'] = dict(conn.execute('SELECT * FROM repositories').fetchone())
        self.calls.clear()
        result = owner.execute(self.db, self.plan, apply=True, receipt_path=self.base/'receipt.json')
        self.assertEqual(result['state'], 'committed')
        self.assertEqual(self.calls.count('repos/example/new/pulls/7'), 4)
        with sqlite3.connect(self.db, factory=owner.store.ClosingConnection) as conn:
            self.assertEqual(conn.execute('SELECT * FROM projects').fetchall(), [(5,2,'NV.txt')])
            self.assertEqual(conn.execute('SELECT * FROM git_version_events').fetchall(), [(5,'synthetic-release',2)])
        self.assertEqual(self.git('rev-parse', 'refs/pull/7/merge'), self.merge)


if __name__ == '__main__':
    unittest.main()
