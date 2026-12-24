from contextlib import closing, redirect_stderr
import io
import json
import os
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

from ai import private_webapp as menu
from tools import telegram_command_webapp as server

DEMO = menu.Route("https://commands.example.invalid", "sample_bot")


class MenuStorageTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.path = self.root / "app" / "private-settings.sqlite"

    def test_exact_replay_and_conflicting_reconfiguration(self):
        menu.initialize(DEMO, self.path)
        before = self.path.read_bytes()
        menu.initialize(DEMO, self.path)
        with self.assertRaises(ValueError):
            menu.initialize(menu.Route(DEMO.origin, "other_bot"), self.path)
        self.assertEqual(menu.load(self.path), DEMO)
        self.assertEqual(self.path.read_bytes(), before)
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.path.parent.stat().st_mode & 0o777, 0o700)

    def test_reject_unsafe_origins_and_identities(self):
        for origin in ("http://example.invalid", "https://", "https://example.invalid/path",
                       "https://name@example.invalid", "https://example.invalid?v=1",
                       "https://example.invalid#app", "https://example.invalid\n",
                       "https://example.invalid:443", "https://example.invalid:65536",
                       "https://example.invalid\\evil", "https://-test.invalid", "https://*.invalid"):
            with self.subTest(origin=origin), self.assertRaises(ValueError):
                menu.Route(origin, DEMO.bot_username)
        for username in ("", "user", "bad bot", "../example_bot", 1, None):
            with self.assertRaises(ValueError):
                menu.Route(DEMO.origin, username)

    def test_activation_fails_before_credential_loading_or_binding(self):
        with patch.object(server, "command_origin", side_effect=ValueError("private")), \
             patch.object(server, "load_runtime_identity") as credentials, \
             patch.object(server, "Server") as bind, redirect_stderr(io.StringIO()) as errors:
            with self.assertRaises(SystemExit):
                server.main([])
            credentials.assert_not_called()
            bind.assert_not_called()
            self.assertNotIn("private", errors.getvalue().lower())

    def test_stale_unit_cannot_change_origin(self):
        menu.initialize(DEMO, self.path)
        with patch.dict(os.environ, {}, clear=True):
            self.assertEqual(menu.origin(self.path), DEMO.origin)
            os.environ[menu._ENV] = DEMO.origin
            self.assertEqual(menu.origin(self.path), DEMO.origin)
            os.environ[menu._ENV] = "https://other.invalid"
            with self.assertRaises(ValueError):
                menu.origin(self.path)

    def test_absence_unsafe_storage_and_stale_journal(self):
        with self.assertRaises(FileNotFoundError):
            menu.load(self.path)
        self.assertFalse(self.path.exists())
        for suffix in ("-wal", "-shm", "-journal"):
            journal = Path(str(self.path) + suffix)
            journal.symlink_to(self.root / "missing")
            with self.assertRaises(ValueError):
                menu.initialize(DEMO, self.path)
            journal.unlink()
        menu.initialize(DEMO, self.path)
        self.path.chmod(0o644)
        with self.assertRaises(PermissionError):
            menu.load(self.path)
        self.path.chmod(0o600)
        (self.root / ".git").write_text("gitdir: example\n")
        with self.assertRaises(ValueError):
            menu.load(self.path)

    def test_ambiguous_and_unknown_records(self):
        menu.initialize(DEMO, self.path)
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("ALTER TABLE command_menu RENAME TO original")
            db.execute("CREATE TABLE command_menu AS SELECT * FROM original UNION ALL SELECT * FROM original")
        with self.assertRaises(ValueError):
            menu.load(self.path)
        for raw in ('{"origin":1,"origin":2,"bot_username":3}', '{"origin":1,"user":2}'):
            with self.assertRaises(ValueError):
                json.loads(raw, object_pairs_hook=menu._fields)

    def test_bridge_path_uses_only_remote_home_and_puts_payload_on_stdin(self):
        from types import SimpleNamespace
        from ai import prompt_transport
        fake = SimpleNamespace(returncode=0, stdout='{"ok":true}')
        config = {"ssh_alias":"host-fixture", "bridge_path":"fixture/bot/bridge.py"}
        with patch.object(prompt_transport.installation, "profile",return_value=config), \
             patch.object(prompt_transport.subprocess, "run", return_value=fake) as run:
            self.assertEqual(prompt_transport.remote({"text": "test_marker"}), {"ok": True})
        command = run.call_args.args[0]
        self.assertEqual(command[-1], 'exec /usr/bin/python3 "$HOME"/fixture/bot/bridge.py')
        self.assertNotIn("test_marker", str(command))
        self.assertEqual(json.loads(run.call_args.kwargs["input"]), {"text": "test_marker"})

    def test_user_units_resolve_against_the_service_home(self):
        folder = Path(__file__).resolve().parents[1] / "tools/systemd"
        for file in ("megavault-database-inventory", "megavault-telegram-command-webapp",
                     "megavault-ccs-pn-sync", "megavault-prompt-sync", "mv-git-sync"):
            text = (folder / (file + ".service")).read_text()
            if file == "megavault-prompt-sync":
                self.assertIn("ExecStart=%h/.local/bin/op-credential --ref EXAMPLE_TELEGRAM_ENV "
                              "--var TELEGRAM_ALLOWED_USER_ID -- /usr/bin/python3 "
                              "%h/MegaVault/tools/prompt_sync.py", text)
                self.assertNotIn("LoadCredential=", text)
                self.assertNotIn("TELEGRAM_BOT_TOKEN", text)
            else:
                self.assertIn("ExecStart=/usr/bin/python3 %h/MegaVault/", text)
            self.assertNotIn("MEGAVAULT_TELEGRAM_WEBAPP_ORIGIN=", text)

    def test_transport_requires_single_field_without_file_fallback(self):
        from tools import prompt_sync
        key = "TELEGRAM_ALLOWED_USER_ID"
        with patch.dict(os.environ, {}, clear=True), patch.object(prompt_sync, "cycle") as send:
            for value in ("", "test", "0", "012", "-1", "123 4"):
                os.environ[key] = value
                with self.assertRaises(RuntimeError):
                    prompt_sync.main()
                self.assertNotIn(key, os.environ)
            send.assert_not_called()
            os.environ[key] = "123"
            prompt_sync.main()
            send.assert_called_once()
            self.assertEqual(send.call_args.args[1], "123")
            self.assertNotIn(key, os.environ)
