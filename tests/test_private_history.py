from pathlib import Path
import tempfile
import unittest

from tools.import_context_history import freeze, verify
from tools.private_source import git


class ContextHistory(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name).resolve()
        self.source = root / "history"
        self.data = self.source / "timeline/demo.jsonl"
        self.data.parent.mkdir(parents=True)
        self.data.write_bytes(b'{"synthetic":true}\r\n')
        self.folder = root / "private"
        git(self.source, "init", "--template=", "-q")
        git(self.source, "add", "timeline")
        git(self.source, "commit", "-qm", "Synthetic")
        self.tip = git(self.source, "rev-parse", "HEAD").decode().strip()

    def test_exact_snapshot_and_backup_no_overwrite(self):
        self.assertEqual(freeze(self.source, self.tip, self.folder), 1)
        self.assertEqual(verify(self.folder / "private-archive.sqlite", self.source, self.tip), 1)
        self.assertEqual(verify(next((self.folder / "backups").iterdir()), self.source, self.tip), 1)
        self.assertEqual(git(self.source, "status", "--porcelain"), b"")
        with self.assertRaises(FileExistsError):
            freeze(self.source, self.tip, self.folder)

    def test_refuse_new_head_local_edits_or_link(self):
        with self.assertRaises(ValueError):
            freeze(self.source, "0"*40, self.folder)
        self.data.write_bytes(b"edited")
        with self.assertRaises(ValueError):
            freeze(self.source, self.tip, self.folder)
        self.data.unlink()
        self.data.symlink_to(self.folder)
        with self.assertRaises(ValueError):
            freeze(self.source, self.tip, self.folder)
        self.assertFalse((self.folder / "private-archive.sqlite").exists())

    def test_unrelated_tracked_member_stops_import(self):
        (self.source / "credentials.json").write_bytes(b"rejected")
        git(self.source, "add", "credentials.json")
        git(self.source, "commit", "-qm", "Invalid fixture")
        tip = git(self.source, "rev-parse", "HEAD").decode().strip()
        with self.assertRaises(ValueError):
            freeze(self.source, tip, self.folder)
