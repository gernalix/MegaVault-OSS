from contextlib import redirect_stdout
import hashlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from tools import private_source as guard


class PrivateSourceTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.repo = self.root / "source"
        self.repo.mkdir()
        self.dest = self.root / "private" / "release"
        self.git("init", "--template=", "-q", "--initial-branch=main")
        self.add("data.txt", b"private-example\n")
        self.git("commit", "-qm", "Legacy history")
        self.first = self.git("rev-parse", "HEAD").decode().strip()
        self.add("program.py", b"print('demo')\n")
        self.git("commit", "-qm", "Code")
        self.review = {"revision": self.git("rev-parse", "HEAD").decode().strip(),
                       "files": [{"path": "program.py", "mode": "100644", "role": "code",
                                  "sha256": hashlib.sha256(b"print('demo')\n").hexdigest()}]}

    def git(self, *args):
        return guard.git(self.repo, *args)

    def add(self, name, data):
        file = self.repo / name
        file.parent.mkdir(exist_ok=True, parents=True)
        file.write_bytes(data)
        self.git("add", "--", name)

    def test_exact_staged_blob_including_renamed_database_and_sidecars(self):
        for index, magic in enumerate(guard.MAGIC):
            self.add(f"resource{index}.txt", magic + b"masked")
            (self.repo / f"resource{index}.txt").write_text("different working tree")
        for path in ("app.db-journal", "roll.sqlite3-shm", "backup/dump.txt",
                     "exports/fixture.txt", "foo.sqlite-wal", ".env.previous"):
            self.add(path, b"x")
        results = guard.check(self.repo, changed_only=True)
        self.assertEqual(results, {"checked": 10, "findings": {"database_header": 4, "private_path": 6}})

    def test_content_and_paths_fail_quietly(self):
        synthetic = ['"chat_id": ' + "123456789", "api_key = " + repr("example-value"),
                     "owner@" + "demo.local", "latitude=" + "12.12345",
                     "/home/" + "sample/demo", "192." + "168.0.4"]
        for n, value in enumerate(synthetic):
            self.add(f"internal-{n}.txt", value.encode())
        out = io.StringIO()
        with patch("sys.argv", ["check", "--repo", str(self.repo), "--changed-only"]), redirect_stdout(out):
            self.assertEqual(guard.main(), 1)
        self.assertEqual(sum(json.loads(out.getvalue())["findings"].values()), len(synthetic))
        for value in [*synthetic, "internal-", str(self.repo)]:
            self.assertNotIn(value, out.getvalue())

    def test_synthetic_domain_must_match_exactly_and_env_dirs_are_private(self):
        self.assertIsNone(guard.inspect("source", b"git@github.com:example/demo.git"))
        self.assertEqual(guard.inspect("source", b"user@" + b"github.com:demo"), "email")
        for suffix in ("example.invalid", "example.com", "users.noreply.github.com"):
            self.assertIsNone(guard.inspect("source", ("user@" + suffix).encode()))
            self.assertEqual(guard.inspect("source", ("user@" + suffix + ".other").encode()), "email")
        self.assertEqual(guard.inspect(".env.local/config", b"conf"), "private_path")
        self.assertIsNone(guard.inspect("demo", b"x" * guard.LIMIT))

    def test_clean_candidate_has_only_one_new_root_and_no_unapproved_files(self):
        before = self.git("rev-parse", "HEAD")
        (self.repo / "program.py").write_text("unstaged data")
        given = guard.candidate(self.repo, self.review, self.dest)
        self.assertEqual(len(given), 40)
        self.assertEqual(guard.git(self.dest, "ls-files"), b"program.py\n")
        self.assertEqual(guard.git(self.dest, "rev-list", "--all", "--count"), b"1\n")
        self.assertFalse(guard.git(self.dest, "remote"))
        self.assertEqual(self.git("rev-parse", "HEAD"), before)
        self.assertEqual((self.dest / "program.py").read_text(), "print('demo')\n")
        with self.assertRaises(ValueError):
            guard.git(self.dest, "cat-file", "-t", self.first)
        (self.dest / "extra").write_text("more")
        with self.assertRaises(ValueError):
            guard.verify_candidate(self.dest, self.review)

    def test_review_pins_contents_modes_revision_and_names(self):
        for change in ({"sha256": "0"*64}, {"mode": "100755"}, {"path": "../program.py"}, {"role": "private"}):
            entry = dict(self.review["files"][0], **change)
            with self.assertRaises(ValueError):
                guard.candidate(self.repo, dict(self.review, files=[entry]), self.dest)
            self.assertFalse(self.dest.exists())
        self.add("program.py", b"changed")
        with self.assertRaises(ValueError):
            guard.candidate(self.repo, self.review, self.dest)

    def test_reject_links_ambiguous_names_and_operational_metadata(self):
        (self.repo / "sym").symlink_to("program.py")
        self.git("add", "sym")
        self.assertEqual(guard.check(self.repo)["findings"], {"special_entry": 1})
        for name in ("/absolute", "folder/../leaf", ".GIT/config", "a\\b", "a//b", "ending.", "n\nl"):
            with self.assertRaises(ValueError):
                guard.relative(name)
        for name in (".github/workflows/test.yml", ".gitattributes", ".gitmodules", ".megavault/entry"):
            self.assertEqual(guard.inspect(name, b"demo", release=True), "review_separately")
        with self.assertRaises(ValueError):
            guard.candidate(self.repo, self.review, self.repo / "release")
