"""Compatibility during the staged move of repo-task into MegaVault."""
import fcntl
import importlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from ai import git_actions, git_purify_engine, git_writer_owner


SOURCE = Path(__file__).resolve().parents[1] / 'tools/git_writer'


class WriterSelectionTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name).resolve()
        self.enterContext(patch.dict(os.environ, HOME=str(self.home), PYTHONDONTWRITEBYTECODE='1'))
        self.enterContext(patch.object(sys, 'path', sys.path.copy()))
        self.enterContext(patch.dict(sys.modules))
        for name in git_writer_owner._MODULES:
            sys.modules.pop(name, None)
        self.cli = self.home / '.local/bin/repo-task'
        self.cli.parent.mkdir(parents=True)
        self.legacy = self.home / '.local/lib/megavault/git_writer/repo_single_writer.py'
        self.bundled = self.home / 'MegaVault/tools/git_writer/repo_single_writer.py'
        for script in (self.legacy, self.bundled):
            script.parent.mkdir(parents=True)
            for path in SOURCE.glob('*.py'):
                shutil.copy2(path, script.parent / path.name)

    def test_import_alone_preserves_installed_owner(self):
        self.assertEqual(git_writer_owner.entrypoint(), self.legacy)
        self.cli.write_text(f'#!/bin/sh\nexec /usr/bin/python3 "{self.legacy}" "$@"\n')
        self.assertEqual(Path(git_purify_engine.owner().__file__), self.legacy)
        self.assertEqual(git_actions.integration_overview()['coverage'], 'owner_snapshot')
        self.assertEqual(importlib.import_module('repo_gc').writer, git_purify_engine.owner())
        self.assertFalse((self.home / '.local/state').exists())

    def test_link_selects_shared_state_and_both_consumers(self):
        self.cli.symlink_to(self.bundled)
        state = self.home / '.local/state/megavault/single-writer'
        receipt = state / 'demo_repo/tasks/existing.json'
        receipt.parent.mkdir(parents=True)
        initial = json.dumps(dict(repo='demo/repo', task_id='existing', status='queued'))
        receipt.write_text(initial)
        writer = git_purify_engine.owner()
        self.assertEqual(Path(writer.__file__), self.bundled)
        self.assertEqual(writer.STATE_ROOT, state)
        self.assertEqual(writer.WORKTREE_ROOT, self.home / '.local/share/megavault/worktrees')
        self.assertEqual(writer.HOOK_MARKER, 'megavault-single-writer-v1')
        self.assertIs(importlib.import_module('repo_gc').writer, writer)
        self.assertEqual(writer.command_catalog_bridge.DEFAULT_STATE_ROOT, state.parent / 'command-events')
        observed = git_actions.integration_overview()
        cli = subprocess.check_output([str(self.cli), 'status-all'], text=True, timeout=10)
        self.assertEqual(observed['tasks'], json.loads(cli)['tasks'])
        self.assertEqual([task['task_id'] for task in observed['tasks']], ['existing'])
        self.assertEqual(receipt.read_text(), initial)
        self.assertFalse((state / 'locks').exists())
        with writer.RepoLock('Demo/Repo'):
            with (state / 'locks/demo_repo.lock').open('r') as contender:
                with self.assertRaises(BlockingIOError):
                    fcntl.flock(contender, fcntl.LOCK_EX | fcntl.LOCK_NB)

    def test_broken_or_foreign_link_never_invokes_another_owner(self):
        foreign = self.home / 'unrelated'
        self.cli.symlink_to(foreign)
        for broken in (True, False):
            if not broken:
                foreign.write_text('raise RuntimeError("foreign writer")')
            with self.subTest(broken=broken), patch.object(subprocess, 'run') as invoked:
                with self.assertRaises(ValueError):
                    git_purify_engine.owner()
                self.assertEqual(git_actions.integration_overview(), {'coverage': 'unknown', 'tasks': []})
                invoked.assert_not_called()

    def test_incomplete_install_never_mixes_gc_with_old_writer(self):
        self.cli.symlink_to(self.bundled)
        missing = self.bundled.parent / 'repo_gc.py'
        missing.unlink()
        sys.path.insert(0, str(self.legacy.parent))
        with self.assertRaisesRegex(ValueError, 'incomplete'):
            git_purify_engine.owner()
        missing.symlink_to(self.legacy.parent / 'repo_gc.py')
        with self.assertRaisesRegex(ValueError, 'incomplete'):
            git_purify_engine.owner()
        self.assertEqual(git_actions.integration_overview()['coverage'], 'unknown')

    def test_existing_task_can_finish_after_an_explicit_switch(self):
        repo = self.home / 'fixture'
        remote = self.home / 'origin.git'
        env = dict(HOME=str(self.home), PATH=os.defpath, GIT_CONFIG_NOSYSTEM='1',
                   GIT_ALLOW_PROTOCOL='file', PYTHONDONTWRITEBYTECODE='1')

        def run(*argv, cwd=self.home):
            result = subprocess.run(argv, cwd=cwd, env=env, text=True,
                                    capture_output=True, timeout=30)
            self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
            return result.stdout.strip()

        run('git', 'init', '--bare', '-b', 'main', remote)
        run('git', 'clone', remote, repo)
        run('git', 'config', 'user.name', 'Test', cwd=repo)
        run('git', 'config', 'user.email', 'test@example.invalid', cwd=repo)
        run('git', 'commit', '--allow-empty', '-m', 'base', cwd=repo)
        run('git', 'push', '-u', 'origin', 'main', cwd=repo)
        task = ('--repo', repo, '--task-id', 'handoff')
        previous = git_writer_owner.entrypoint()
        worktree = Path(run(sys.executable, '-B', previous, 'start', *task))
        hook = repo / '.git/hooks/reference-transaction'
        original = hook.read_bytes()
        (worktree / 'change').write_text('handoff\n')
        run('git', 'add', 'change', cwd=worktree)
        run('git', 'commit', '-m', 'change', cwd=worktree)
        head = run('git', 'rev-parse', 'HEAD', cwd=worktree)
        self.cli.symlink_to(self.bundled)
        result = json.loads(run(self.cli, 'finish', *task, '--test-command',
                                json.dumps(['git', 'diff', '--check', 'HEAD^', 'HEAD'])))
        self.assertEqual(result['status'], 'merged')
        self.assertEqual(result['merge_sha'], head)
        self.assertEqual(run('git', 'rev-parse', 'main', cwd=remote), head)
        self.assertFalse(worktree.exists())
        self.assertEqual(hook.read_bytes(), original)
        rows = json.loads(run(sys.executable, '-B', previous, 'status-all'))['tasks']
        self.assertEqual([(t['task_id'], t['status']) for t in rows], [('handoff', 'merged')])

    def test_changed_selection_requires_fresh_process(self):
        git_purify_engine.owner()
        self.cli.symlink_to(self.bundled)
        with self.assertRaisesRegex(ValueError, 'origin changed'):
            git_purify_engine.owner()
