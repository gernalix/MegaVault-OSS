"""CCS note-first Pn metadata reconciliation. All tests use isolated SQLite fixtures."""
import sqlite3
import tempfile
import unittest
from pathlib import Path

from ai.prompt_codex import Registry
from tools.ccs_pn_sync import reconcile, read_ccs


class CcsPnSyncTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.ccs = Path(folder.name) / "ccs.sqlite"
        self.vault = Path(folder.name) / "megavault.sqlite"
        with sqlite3.connect(self.ccs) as db:
            db.executescript("""
                CREATE TABLE contexts (id TEXT PRIMARY KEY, url TEXT NOT NULL, note TEXT NOT NULL);
                CREATE TABLE twins (
                  context_id TEXT UNIQUE, codex_deep_link TEXT NOT NULL
                );
            """)
        with sqlite3.connect(self.vault) as db:
            db.executescript("CREATE TABLE projects (project_id INTEGER PRIMARY KEY); INSERT INTO projects VALUES (42);")
        self.registry = Registry(self.vault)
        self.registry.migrate()
        self.registry.create({
            "request_key": "one", "project_id": 42, "title": "Test",
            "human_description": "Esegue il lavoro descritto nel prompt di questa verifica.", "prompt_body": "prompt", "is_goal": True,
            "model": "gpt-test", "reasoning": "medium", "megavault_mode": "STANDARD",
        })
        self.url = "https://chatgpt.com/g/g-p-project/c/real-thread"

    def context(self, name="ctx", note="P1", url=None, link=None):
        with sqlite3.connect(self.ccs) as db:
            db.execute(
                "INSERT OR REPLACE INTO contexts(id,url,note) VALUES (?,?,?)",
                (name, url or self.url, note),
            )
            if link:
                db.execute(
                    "INSERT OR REPLACE INTO twins(context_id,codex_deep_link) VALUES (?,?)",
                    (name, link),
                )

    def test_partial_then_link_then_idempotent(self):
        self.context(note="P1\nHuman-readable notes follow")
        self.assertEqual(read_ccs(self.ccs)["P1"][0]["url"], self.url)
        run = reconcile(self.ccs, self.vault)
        self.assertEqual(run["updated"], 1)
        self.assertEqual(run["waiting_codex"], 1)
        self.assertEqual(self.registry.show("P1")["chatgpt_source_url"], self.url)
        self.assertIsNone(self.registry.show("P1")["codex_deeplink"])
        self.assertEqual(reconcile(self.ccs, self.vault)["unchanged"], 1)

        self.context(link="codex://threads/11111111-1111-4111-8111-111111111111")
        preview = reconcile(self.ccs, self.vault, dry_run=True)
        self.assertEqual(preview["planned"], 1)
        self.assertIsNone(self.registry.show("P1")["codex_deeplink"])
        self.assertEqual(reconcile(self.ccs, self.vault)["updated"], 1)
        state = self.registry.show("P1")
        self.assertEqual(state["codex_deeplink"], "codex://threads/11111111-1111-4111-8111-111111111111")
        self.assertTrue(state["verification"]["VALID"])
        self.assertTrue(state["verification"]["COMPLETE"])
        self.assertEqual(reconcile(self.ccs, self.vault)["unchanged"], 1)

    def test_only_first_chrome_note_line_matches(self):
        self.context(note="Something else\nP1")
        self.assertEqual(reconcile(self.ccs, self.vault)["noted_prompts"], 0)
        self.context(note="P1: title")
        self.assertEqual(reconcile(self.ccs, self.vault)["noted_prompts"], 0)
        self.context(note=" P1  \nmore text")
        self.assertEqual(reconcile(self.ccs, self.vault)["updated"], 1)

    def test_duplicate_note_fails_closed(self):
        self.context()
        self.context(name="other", url="https://chatgpt.com/c/other-thread")
        run = reconcile(self.ccs, self.vault)
        self.assertEqual(run["state"], "PARTIAL")
        self.assertEqual(run["problems"][0]["reason"], "ambiguous_ccs_note")
        self.assertIsNone(self.registry.show("P1")["chatgpt_source_url"])

    def test_invalid_link_and_immutable_conflict(self):
        self.context(url="https://example.com/c/untrusted")
        self.assertEqual(reconcile(self.ccs, self.vault)["problems"][0]["reason"], "invalid_chatgpt_context_url")
        self.context(link="https://example.com/not-a-codex-thread")
        self.assertEqual(reconcile(self.ccs, self.vault)["problems"][0]["reason"], "invalid_codex_deeplink")
        self.registry.update("P1", {"chatgpt_source_url": "https://chatgpt.com/c/existing"})
        self.context(link="codex://threads/22222222-2222-4222-8222-222222222222")
        run = reconcile(self.ccs, self.vault)
        self.assertEqual(run["problems"][0]["reason"], "immutable_metadata_conflict")
        self.assertIsNone(self.registry.show("P1")["codex_deeplink"])

    def test_unregistered_or_cancelled_id_is_never_allocated(self):
        self.context(note="P77")
        self.assertEqual(reconcile(self.ccs, self.vault)["problems"][0]["reason"], "pn_not_registered")
        self.context(note="P1")
        self.registry.update("P1", {"status": "cancelled"})
        self.assertEqual(reconcile(self.ccs, self.vault)["problems"][0]["reason"], "pn_cancelled")

    def test_two_explicit_ids_can_share_source_and_chat(self):
        self.registry.create({
            "request_key": "two", "project_id": 42, "title": "Test two",
            "human_description": "Esegue il lavoro descritto nel prompt di questa verifica.", "prompt_body": "prompt 2", "is_goal": True,
            "model": "gpt-test", "reasoning": "medium", "megavault_mode": "STANDARD",
        })
        self.context(note="P1",link="codex://threads/11111111-1111-4111-8111-111111111111")
        self.context(name="other", note="P2",link="codex://threads/11111111-1111-4111-8111-111111111111")
        run = reconcile(self.ccs, self.vault)
        self.assertEqual(run["blocked"], 0)
        self.assertEqual(run["updated"], 2)
        self.assertEqual(self.registry.chat("11111111-1111-4111-8111-111111111111")["prompt_ids"],["P1","P2"])

    def test_missing_database_not_created(self):
        missing = self.ccs.parent / "not-existing.sqlite"
        with self.assertRaises(FileNotFoundError):
            read_ccs(missing)
        self.assertFalse(missing.exists())


if __name__ == "__main__":
    unittest.main()
