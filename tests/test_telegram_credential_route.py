"""Validate reader routing with no contacts, credentials or application jobs."""
import hashlib
import os
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from tools import chat_acquire_run

BASE = Path(__file__).resolve().parents[1]
UNITS = BASE / 'tools' / 'systemd'


class TelegramRouteTests(unittest.TestCase):
    def test_no_fallback_to_a_local_secret_file(self):
        from ai.telegram_command_webapp import load_runtime_identity
        for directory in ("", "relative/path"):
            with patch.dict(os.environ, {"CREDENTIALS_DIRECTORY":directory}), \
                    patch.object(Path, "read_text") as read, self.assertRaises(RuntimeError):
                load_runtime_identity()
            read.assert_not_called()

    def test_api_credential_selection(self):
        with patch.dict(os.environ, {'CHAT_PEOPLE_READER_JAR': '/fake/reader.jar'}), \
                patch.object(chat_acquire_run.people, 'refresh', return_value={}), \
                patch.object(chat_acquire_run.subprocess, 'run',
                             return_value=SimpleNamespace(stdout='{}', returncode=0)) as run, \
                patch('builtins.print'):
            self.assertEqual(chat_acquire_run.main(), 0)
        self.assertEqual(run.call_count, 2)
        command = run.call_args_list[1].args[0]
        self.assertEqual(command[:8], [str(Path.home()/'.local/bin/op-credential'),
                                       '--ref', 'EXAMPLE_TELEGRAM_API_ENV',
                                       '--var', 'TELEGRAM_API_ID', '--var', 'TELEGRAM_API_HASH', '--'])
        self.assertEqual(command[-1], 'telegram')

    def test_command_server_uses_mandatory_preloader(self):
        fields = ['TELEGRAM_BOT_TOKEN', 'TELEGRAM_ALLOWED_USER_ID']
        selector = hashlib.sha256('\n'.join(sorted(fields)).encode()).hexdigest()[:12]
        text = (UNITS / 'megavault-telegram-command-webapp.service').read_text()
        for directive in ('Requires', 'After'):
            self.assertIn(directive + '=megavault-telegram-command-vault.service', text)
        self.assertIn('LoadCredential=telegram.env:%t/example-credentials/'
                      f'EXAMPLE_TELEGRAM_ENV--{selector}.env', text)
        self.assertNotIn('/secrets/telegram.env', text)
        for suffix in ('.service', '-retry.conf'):
            producer = (UNITS / ('megavault-telegram-command-vault' + suffix)).read_text()
            self.assertIn('/op-credential --ref EXAMPLE_TELEGRAM_ENV --var '
                          + ' --var '.join(fields) + ' --write-env', producer)
            self.assertNotIn('bws-credential', producer)
