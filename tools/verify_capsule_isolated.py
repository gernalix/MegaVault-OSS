#!/usr/bin/env python3
"""Verify tracked working inputs in a private sandbox, never the live registry.

Reuse the tracked-code/synthetic-data fixture contract from tests/test_megavault.py
and the existing CI validation commands. Host Git history and ignored data are
not made available to application tests.
"""
from __future__ import annotations

import argparse
from pathlib import Path
import shutil
import subprocess
import tempfile


def stage_tracked(source: Path, destination: Path) -> None:
    source = source.resolve()
    names = subprocess.check_output(
        ["git", "-C", str(source), "ls-files", "-z"], text=True
    ).split("\0")
    destination.mkdir(parents=True, exist_ok=True, mode=0o700)
    for name in filter(None, names):
        relative = Path(name)
        if relative.is_absolute() or ".." in relative.parts or ".git" in relative.parts:
            raise ValueError("unsafe tracked source path")
        if (relative.suffix.lower() in {".sqlite", ".sqlite3", ".db", ".db3"}
                or relative.name.lower().endswith(("-wal", "-shm", "-journal"))
                or relative.parts[0] in {"secrets", "private"}):
            raise ValueError("operational data must not be a tracked test input")
        original = source / relative
        try:
            original.resolve().relative_to(source)
        except ValueError:
            raise ValueError("tracked source escapes repository") from None
        if not original.is_file():
            raise ValueError("tracked source is missing or not a regular file")
        target = destination / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(original, target)


BOOTSTRAP = """import pathlib,shutil,subprocess,sys
subprocess.run(['git','init','-q'],check=True)
subprocess.run(['git','add','-A'],check=True)
from tools.synthetic_registry import build
build('megavault.sqlite')
for arguments in [['migrate'],['validate'],['command-catalog','validate','--manifest','.megavault/commands-v1.json']]:
    subprocess.run([sys.executable,'-B','megavault.py',*arguments],check=True)
raise SystemExit(subprocess.call([sys.executable,'-B','-m','unittest','discover','-s','tests','-q']))
"""


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--git-writer", action="store_true",
                        help="run the standalone Git writer suite with file-only Git remotes")
    args = parser.parse_args()
    workdir = "/tmp/work"
    if args.git_writer:
        workdir += "/tools/git_writer"
        mounts = []
        extra_env = ["--setenv", "GIT_ALLOW_PROTOCOL", "file"]
        checks = ["-m", "unittest", "discover", "-s", "tests", "-q"]
    else:
        node = shutil.which("node")
        if node is None:
            parser.exit(2, "Node.js is required by the isolated UI tests.\n")
        mounts = ["--ro-bind", str(Path(node).resolve()), "/run/mv-bin/node"]
        extra_env = []
        checks = ["-c", BOOTSTRAP]
    with tempfile.TemporaryDirectory(prefix="mv-capsule-fixture-") as temporary:
        staged = Path(temporary) / "source"
        stage_tracked(args.repo, staged)
        command = [
            "bwrap", "--die-with-parent", "--unshare-net", "--unshare-pid",
            "--ro-bind", "/", "/", "--tmpfs", "/home", "--tmpfs", "/run",
            "--tmpfs", "/tmp", "--tmpfs", "/mnt", "--tmpfs", "/media",
            "--tmpfs", "/var/lib", "--proc", "/proc", "--dev", "/dev",
            "--dir", "/run/mv-bin", *mounts,
            "--bind", str(staged), "/tmp/work", "--chdir", workdir, "--clearenv",
            "--setenv", "PATH", "/run/mv-bin:/usr/bin:/bin", "--setenv", "HOME", "/tmp",
            "--setenv", "PYTHONPATH", workdir, "--setenv", "PYTHONDONTWRITEBYTECODE", "1",
            "--setenv", "GIT_CONFIG_NOSYSTEM", "1", *extra_env,
            "/usr/bin/python3", "-B", *checks,
        ]
        return subprocess.call(command)


if __name__ == "__main__":
    raise SystemExit(main())
