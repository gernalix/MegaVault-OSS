import importlib.util
from pathlib import Path
import subprocess
import tempfile
import unittest

spec = importlib.util.spec_from_file_location(
    "capsule_isolation", Path(__file__).resolve().parents[1] / "tools/verify_capsule_isolated.py"
)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class TrackedInputIsolationTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.source = self.root / "source"
        self.source.mkdir()
        subprocess.run(["git", "init", "-q", str(self.source)], check=True)

    def track(self, name, content):
        path = self.source / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content)
        subprocess.run(["git", "-C", str(self.source), "add", "--", name], check=True)
        return path

    def test_current_tracked_bytes_and_modes_without_ignored_or_untracked_data(self):
        path = self.track("tool.py", "old working version")
        self.track(".gitignore", "megavault.sqlite\nsecrets/\n")
        path.write_text("current reviewed working version")
        path.chmod(0o755)
        (self.source / "megavault.sqlite").write_bytes(b"private fixture, not an operational database")
        (self.source / "secrets").mkdir()
        (self.source / "secrets/fixture").write_text("must stay outside test inputs")
        (self.source / "unreviewed.py").write_text("untracked")
        target = self.root / "staged"
        module.stage_tracked(self.source, target)
        self.assertEqual((target / "tool.py").read_text(), "current reviewed working version")
        self.assertEqual((target / "tool.py").stat().st_mode & 0o777, 0o755)
        self.assertFalse((target / ".git").exists())
        self.assertFalse((target / "megavault.sqlite").exists())
        self.assertFalse((target / "secrets").exists())
        self.assertFalse((target / "unreviewed.py").exists())

    def test_tracked_symlink_cannot_escape_repository(self):
        outside = self.root / "outside"
        outside.write_text("private fixture")
        (self.source / "escape").symlink_to(outside)
        subprocess.run(["git", "-C", str(self.source), "add", "escape"], check=True)
        with self.assertRaisesRegex(ValueError, "escapes repository"):
            module.stage_tracked(self.source, self.root / "staged")

    def test_even_force_tracked_operational_database_is_rejected(self):
        self.track("megavault.sqlite", "runtime fixture")
        with self.assertRaisesRegex(ValueError, "operational data"):
            module.stage_tracked(self.source, self.root / "staged")


if __name__ == "__main__":
    unittest.main()
