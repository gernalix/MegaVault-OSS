"""Legacy Pn/Batch data must remain readable but no longer mint runtime entities."""
import json
import io
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from contextlib import redirect_stdout

import megavault
from ai.batches import Batches
from ai.prompt_codex import Registry
from ai.git_purity import parser as purity_parser

class LegacyRetirementTests(unittest.TestCase):
    def test_main_blocks_pn_and_batch_mutations_before_dispatch(self):
        blocked=(("prompt","create"),("prompt","launch"),("prompt","update"),
                 ("batch","create"),("batch","delete"),("batch","reconcile"))
        for cmd,op in blocked:
            with self.subTest(cmd=cmd,op=op):
                stream=io.StringIO()
                with patch("ai.project_nv.banner"),patch.object(megavault,"_dispatch_prompt",side_effect=AssertionError("should not run")),patch.object(megavault,"_dispatch_batch",side_effect=AssertionError("should not run")),redirect_stdout(stream):
                    self.assertEqual(megavault.main([cmd,op]),2)
                self.assertEqual(json.loads(stream.getvalue())["status"],"RETIRED")

    def test_history_read_only_lookup_remains_available(self):
        for cmd,op in (("prompt","show"),("prompt","verify"),
                       ("batch","show"),("batch","list")):
            with self.subTest(cmd=cmd,op=op):
                with patch("ai.project_nv.banner"),patch.object(megavault,"_dispatch_prompt",return_value=0) as p,patch.object(megavault,"_dispatch_batch",return_value=0) as b:
                    self.assertEqual(megavault.main([cmd,op]),0)
                    (p if cmd=="prompt" else b).assert_called_once()

    def test_native_chat_registry_writers_remain_available(self):
        # The old Pn namespace also contains the working Codex chat archive.
        # A deployed systemd service still calls "prompt archive-sync".
        for action in ("archive-sync", "analysis-queue", "analysis-backlog",
                       "analysis-export", "analysis-commit", "steer-refresh"):
            with self.subTest(action=action):
                with patch("ai.project_nv.banner"), patch.object(
                    megavault, "_dispatch_prompt", return_value=0
                ) as dispatch:
                    self.assertEqual(megavault.main(["prompt", action]), 0)
                dispatch.assert_called_once()

    def test_other_historical_readers_remain_available(self):
        for args in (["prompt", "pending"], ["batch", "queue"]):
            with self.subTest(args=args):
                with patch("ai.project_nv.banner"), patch.object(
                    megavault, "_dispatch_prompt", return_value=0
                ) as prompt, patch.object(megavault, "_dispatch_batch", return_value=0) as batch:
                    self.assertEqual(megavault.main(args), 0)
                (prompt if args[0] == "prompt" else batch).assert_called_once()

    def test_canonical_writer_denies_new_legacy_ids(self):
        with tempfile.TemporaryDirectory() as tmp:
            registry=Registry(Path(tmp)/"archive.sqlite")
            with patch("ai.prompt_codex.is_canonical_database",return_value=True):
                with self.assertRaisesRegex(ValueError,"retired"):
                    registry.create({})
            with patch("ai.runtime_db.is_canonical_database",return_value=True):
                with self.assertRaisesRegex(ValueError,"retired"):
                    Batches(registry).mutate("create",request_key="x",expected={})

    def test_no_bulk_auto_allocation_flag(self):
        with self.assertRaises(SystemExit):
            purity_parser("mv-git-purify").parse_args(["--project-id","23","--plan","--reserve-goals"])

if __name__=="__main__":
    unittest.main()
