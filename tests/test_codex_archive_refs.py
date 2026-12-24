"""Canonical Codex chat ↔ indexed JSONL references, including multi-source threads."""
import gzip
import os
from pathlib import Path
import sqlite3
import unittest
from unittest.mock import patch

from ai.codex_archive_refs import sync
from tests.test_prompt_analysis import AnalysisTests

CID = "11111111-1111-4111-8111-111111111111"
OTHER = "22222222-2222-4222-8222-222222222222"
ALIAS = "33333333-3333-4333-8333-333333333333"


class ArchiveRefsTests(unittest.TestCase):
    setUp = AnalysisTests.setUp
    event = AnalysisTests.event
    message = AnalysisTests.message
    write = AnalysisTests.write

    def make_index(self):
        index = self.root / "archive/index/archive.sqlite"
        index.parent.mkdir(parents=True, exist_ok=True)
        with sqlite3.connect(index) as c:
            c.execute(
                "CREATE TABLE sessions (archive_id TEXT PRIMARY KEY,session_id TEXT NOT NULL,"
                "raw_archive_path TEXT NOT NULL,normalized_path TEXT NOT NULL,"
                "source_path TEXT NOT NULL,source_sha256 TEXT NOT NULL,status TEXT NOT NULL,"
                "first_timestamp_utc TEXT,last_timestamp_utc TEXT)"
            )
            for i, (archive_id, session_id) in enumerate(((CID, CID), (ALIAS, CID), (OTHER, OTHER))):
                raw = index.parent.parent / "raw/sessions" / f"{archive_id}.jsonl.gz"
                normalized = index.parent.parent / "normalized/sessions" / f"{archive_id}.jsonl"
                raw.parent.mkdir(parents=True, exist_ok=True)
                normalized.parent.mkdir(parents=True, exist_ok=True)
                with gzip.open(raw, "wb") as f:
                    f.write(b'{"type":"session_meta"}\n')
                normalized.write_text('{"top_type":"session_meta"}\n')
                c.execute(
                    "INSERT INTO sessions VALUES (?,?,?,?,?,?,?,?,?)",
                    (archive_id, session_id, str(raw), str(normalized),
                     f"/original/{archive_id}.jsonl", "a" * 64, "complete",
                     f"2026-10-15T0{i}:00:00Z", f"2026-10-15T0{i}:01:00Z"),
                )
        return index

    def test_unconfigured_index_keeps_chat_readable_and_refuses_sync(self):
        with patch.dict(os.environ, {"CODEX_SESSION_ARCHIVE_DB": ""}), \
                patch("ai.codex_archive_refs.input_path", return_value=None):
            archive = self.r.chat(CID)["archive"]
            self.assertEqual("index_unavailable", archive["status"])
            self.assertIsNone(archive["index_path"])
            self.assertEqual([], archive["sources"])
            with self.assertRaisesRegex(ValueError, "index unavailable"):
                sync(self.r)

    def test_registers_every_unique_chat_and_all_jsonl_sources_without_duplication(self):
        index = self.make_index()
        with patch.dict(os.environ, {"CODEX_SESSION_ARCHIVE_DB": str(index)}):
            first = sync(self.r)
            self.assertEqual(first["archive_records"], 3)
            self.assertEqual(first["unique_chats"], 2)
            self.assertEqual(first["new_archive_refs"], 3)
            self.assertEqual(first["new_chats"], 1)  # fixture bound CID to P1
            chat = self.r.chat(CID)
            self.assertEqual(chat["prompt_ids"], ["P1"])
            self.assertEqual(chat["archive"]["reference_count"], 2)
            self.assertEqual(len(chat["archive"]["sources"]), 2)
            self.assertTrue(all(s["raw_archive_path"].endswith(".jsonl.gz")
                                for s in chat["archive"]["sources"]))
            self.assertEqual(chat["analizzato"], 0)
            self.assertEqual(sync(self.r)["new_archive_refs"], 0)
            self.assertEqual(sync(self.r)["new_chats"], 0)
            with sqlite3.connect(self.db) as c:
                self.assertEqual(c.execute("PRAGMA foreign_key_check").fetchall(), [])
                self.assertEqual(c.execute("SELECT count(*) FROM codex_chat_archive_refs").fetchone()[0], 3)
                with self.assertRaises(sqlite3.DatabaseError):
                    c.execute("UPDATE codex_chat_archive_refs SET chat_id=? WHERE archive_id=?", (OTHER, CID))
            self.assertEqual(self.r.chat(OTHER)["prompt_ids"], [])

    def test_missing_jsonl_aborts_without_partial_registry_writes(self):
        index = self.make_index()
        path = index.parent.parent / "raw/sessions" / f"{ALIAS}.jsonl.gz"
        path.unlink()
        with self.assertRaisesRegex(ValueError, "missing archived JSONL"):
            sync(self.r, index)
        with sqlite3.connect(self.db) as c:
            self.assertEqual(c.execute("SELECT count(*) FROM codex_chat_archive_refs").fetchone()[0], 0)

    def test_archive_sync_cli_returns_stable_registry_refs(self):
        from contextlib import redirect_stdout
        from io import StringIO
        from ai.prompt_codex import dispatch
        import json
        index = self.make_index()
        result = StringIO()
        with redirect_stdout(result):
            code = dispatch(['prompt', 'archive-sync', '--archive-index', str(index)], self.db)
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(result.getvalue())['new_archive_refs'], 3)

    def test_megavault_entrypoint_preserves_archive_sync(self):
        # End-to-end CLI route on disposable DB; no production DB writes.
        import json
        from contextlib import redirect_stdout
        from io import StringIO
        import megavault
        index = self.make_index()
        with sqlite3.connect(self.db) as c:
            previous_prompts = c.execute("SELECT count(*) FROM prompt_codex").fetchone()[0]
        out = StringIO()
        with patch.object(megavault, "DB", self.db), patch(
            "ai.project_nv.banner"
        ), redirect_stdout(out):
            code = megavault.main(
                ["prompt", "archive-sync", "--archive-index", str(index)]
            )
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out.getvalue())["new_archive_refs"], 3)
        with sqlite3.connect(self.db) as c:
            self.assertEqual(
                c.execute("SELECT count(*) FROM codex_chat_archive_refs").fetchone()[0], 3
            )
            self.assertEqual(
                c.execute("SELECT count(*) FROM prompt_codex").fetchone()[0],
                previous_prompts,
            )

    def test_archive_locator_conflict_never_rebinds(self):
        index = self.make_index()
        sync(self.r, index)
        with sqlite3.connect(index) as c:
            c.execute("UPDATE sessions SET session_id=? WHERE archive_id=?", (OTHER, ALIAS))
        with self.assertRaisesRegex(ValueError, "conflicting immutable"):
            sync(self.r, index)
        with sqlite3.connect(self.db) as c:
            self.assertEqual(c.execute("SELECT chat_id FROM codex_chat_archive_refs WHERE archive_id=?", (ALIAS,)).fetchone()[0], CID)


if __name__ == "__main__":
    unittest.main()
