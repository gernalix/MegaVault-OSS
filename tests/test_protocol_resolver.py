"""Resolver boundaries: immutable content, fail closed, no browser/consumer writes."""
import importlib.util
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('protocol_resolver', ROOT / 'tools/protocol_resolver.py')
resolver = importlib.util.module_from_spec(spec); spec.loader.exec_module(resolver)
LOGIN_LINK = resolver.LOGIN_URL + '#' + resolver.LOGIN_ANCHOR
GUIDE = """
## Segreti, credenziali e 1Password

### Ingresso operativo per ogni login
1. Pick a workflow.
| Example | [Sample workflow](#sample-workflow) |

### Sample workflow
1. Verify the destination.
"""


class ResolverTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(); self.addCleanup(self.temp.cleanup)
        self.repo = Path(self.temp.name)
        self.git('init', '--initial-branch=main')
        self.git('config', 'user.name', 'Test'); self.git('config', 'user.email', 'test@example.invalid')
        self.git('remote', 'add', 'origin', resolver.REMOTE)
        (self.repo / 'ai').mkdir()
        for name in resolver.DOCUMENTS:
            (self.repo / 'ai' / name).write_text('# Preamble\n\n## Protocol resolution\noriginal\n\n### Child\nchild\n\n## Other\nother\n')
        with (self.repo / 'ai' / resolver.LOGIN_SOURCE).open('a') as handle:
            handle.write(GUIDE)
        self.git('add', 'ai'); self.git('commit', '-m', 'fixture')
        self.sha = self.git('rev-parse', 'HEAD').stdout.decode().strip()

    def git(self, *args):
        return subprocess.run(['git', '-C', str(self.repo), *args], capture_output=True, check=True)

    def test_cli_resolves_its_containing_checkout_from_another_directory(self):
        tools = self.repo / 'tools'
        tools.mkdir()
        script = tools / 'protocol_resolver.py'
        script.write_bytes((ROOT / 'tools/protocol_resolver.py').read_bytes())
        result = subprocess.run(
            ['python3', '-B', str(script), '--verified-sha', self.sha, 'check'],
            cwd=self.repo.parent, capture_output=True, text=True, check=True,
        )
        self.assertIn(self.sha, result.stdout)

    def test_dirty_working_text_is_not_authority_and_reuse_has_no_network(self):
        target = self.repo / 'ai/META_INFRASTRUCTURE.md'
        target.write_text('uncommitted replacement')
        with patch.object(resolver, 'git', wraps=resolver.git) as calls:
            result = resolver.read(self.repo, ['META_INFRASTRUCTURE.md#Protocol resolution'], self.sha)
        self.assertIn('original', result['sections'][0]['text'])
        self.assertNotIn('Other', result['sections'][0]['text'])
        self.assertIn('Child', result['sections'][0]['text'])
        self.assertFalse(result['remote_verified'])
        self.assertFalse(any(c.args[1] in ('fetch', 'ls-remote') for c in calls.call_args_list))
        self.assertEqual('uncommitted replacement', target.read_text())

    def test_only_preamble_without_heading(self):
        result = resolver.read(self.repo, ['PROJECT_POLICY.md'], self.sha)
        self.assertEqual('# Preamble\n', result['sections'][0]['text'])

    def test_legacy_pn_document_is_not_a_live_protocol(self):
        with self.assertRaisesRegex(resolver.Blocked, 'unsupported_document'):
            resolver.read(self.repo, ['PN_PROTOCOL.md'], self.sha)

    def test_missing_duplicate_heading_and_path_fail_closed(self):
        for text, heading in [('# X\n', 'missing'), ('## X\na\n## X\nb\n', 'X')]:
            with self.assertRaises(resolver.Blocked): resolver.section(text, heading)
        for name in ('../megavault.sqlite', 'missing.md'):
            with self.assertRaises(resolver.Blocked): resolver.blob(self.repo, self.sha, name)
        with self.assertRaises(resolver.Blocked): resolver.revision(self.repo, 'bad')

    def test_wrong_remote_or_absent_revision_blocks(self):
        with self.assertRaisesRegex(resolver.Blocked, 'verified_revision_missing'):
            resolver.revision(self.repo, '0' * 40)
        self.git('remote', 'set-url', 'origin', 'https://example.invalid/other.git')
        with self.assertRaisesRegex(resolver.Blocked, 'unexpected_origin'):
            resolver.revision(self.repo, self.sha)

    def test_network_failure_has_no_memory_fallback(self):
        original = resolver.git
        def unavailable(repo, *args, **kwargs):
            if args[0] == 'ls-remote': raise resolver.Blocked('git_ls-remote_failed')
            return original(repo, *args, **kwargs)
        origin = "https://github.com/example/MegaVault.git"
        self.git("remote","set-url","origin",origin)
        with patch.object(resolver, 'git', side_effect=unavailable), patch.object(resolver,'REMOTE',origin):
            with self.assertRaisesRegex(resolver.Blocked, 'ls-remote'):
                resolver.read(self.repo, ['PROJECT_POLICY.md'])

    def test_login_links_use_exact_verified_blob_and_only_requested_steps(self):
        source = self.repo / 'ai' / resolver.LOGIN_SOURCE
        source.write_text('uncommitted text')
        selectors = [LOGIN_LINK, resolver.LOGIN_SOURCE + '#' + resolver.LOGIN_ENTRY,
                     'ai/' + resolver.LOGIN_SOURCE + '#' + resolver.LOGIN_ANCHOR,
                     resolver.LOGIN_URL + '#sample-workflow']
        with patch.object(resolver, 'git', wraps=resolver.git) as calls:
            items = resolver.read(self.repo, selectors, self.sha)['sections']
        self.assertEqual(items[0], items[1])
        self.assertEqual(items[1], items[2])
        self.assertNotIn('Verify the destination.', items[0]['text'])
        self.assertIn('Verify the destination.', items[3]['text'])
        self.assertFalse(any(c.args[1] in ('fetch', 'ls-remote') for c in calls.call_args_list))

    def test_links_do_not_authorize_other_origins_or_branches(self):
        for link in (LOGIN_LINK.replace('github.com', 'other.invalid'),
                     LOGIN_LINK.replace('main', 'task'),
                     LOGIN_LINK.replace('MegaVault', 'other'),
                     LOGIN_LINK.replace('/ai/', '/ai/../ai/'),
                     LOGIN_LINK + '-old'):
            with self.subTest(link=link), self.assertRaises(resolver.Blocked):
                resolver.read(self.repo, [link], self.sha)

    def test_login_check_detects_stale_links_duplicates_and_empty_steps(self):
        self.assertEqual(1, resolver.check(self.repo, self.sha)['login_routes'])
        for invalid in (
                GUIDE.replace('#sample-workflow', '#missing'),
                GUIDE.replace('### Sample workflow', '#### Sample workflow'),
                GUIDE + '\n### Sample workflow\n1. Again.\n',
                GUIDE + '\n### SAMPLE WORKFLOW\n1. Again.\n',
                GUIDE + '\n### Missing route\n1. New.\n',
                GUIDE.replace('1. Verify the destination.', ''),
                GUIDE + '\n3. Skipped step.\n',
                GUIDE + '\n1. Repeated step.\n',
                GUIDE + '\n2. \n',
                GUIDE.replace('1. Pick a workflow.', ''),
                GUIDE.replace('[Sample workflow]', '[Wrong title]')):
            with self.subTest(invalid=invalid), self.assertRaises(resolver.Blocked):
                resolver.login_routes(invalid)

    def test_missing_or_changed_login_reference_fails_without_editing_consumer(self):
        consumer = self.repo / 'AGENTS.md'
        prefix = 'tools/protocol_resolver.py ' + ' '.join(resolver.DOCUMENTS)
        for suffix in ('', LOGIN_LINK + '-old', LOGIN_LINK.replace('main', 'draft'),
                       'https://other.invalid/?target=' + LOGIN_LINK,
                       LOGIN_LINK + '\n' + LOGIN_LINK):
            before = prefix + '\n' + suffix
            consumer.write_text(before)
            with self.assertRaisesRegex(resolver.Blocked, 'consumer_login_reference_drift'):
                resolver.check(self.repo, self.sha, consumer)
            self.assertEqual(before, consumer.read_text())

    def test_duplicate_triggers_and_section_changes_never_rewrite_consumer(self):
        consumer = self.repo / 'AGENTS.md'
        consumer.write_text('tools/protocol_resolver.py ' + ' '.join(resolver.DOCUMENTS) + '\n' + LOGIN_LINK)
        before = consumer.read_bytes(); timestamp = consumer.stat().st_mtime_ns
        first = resolver.check(self.repo, self.sha, consumer)
        self.assertEqual(first, resolver.check(self.repo, self.sha, consumer))
        path = self.repo / 'ai/META_INFRASTRUCTURE.md'
        path.write_text(path.read_text().replace('original', 'updated'))
        self.git('add', 'ai'); self.git('commit', '-m', 'section only')
        new_sha = self.git('rev-parse', 'HEAD').stdout.decode().strip()
        self.assertEqual('PASS', resolver.check(self.repo, new_sha, consumer)['status'])
        self.assertEqual(before, consumer.read_bytes()); self.assertEqual(timestamp, consumer.stat().st_mtime_ns)
        consumer.write_text('drift')
        with self.assertRaisesRegex(resolver.Blocked, 'consumer_reference_drift'):
            resolver.check(self.repo, new_sha, consumer)


if __name__ == '__main__': unittest.main()
