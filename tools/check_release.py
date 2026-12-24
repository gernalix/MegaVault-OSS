#!/usr/bin/env python3
"""Exercise the committed source in an isolated temporary installation."""
from argparse import ArgumentParser
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
SUITES = {
    "core": ["-s", "tests"],
    "writer": ["-s", "tools/git_writer/tests"],
    "adb": ["-s", "tools", "-p", "test_adb_device_gate.py"],
}


def check(suite):
    if not shutil.which("git"):
        raise RuntimeError("Git required")
    with tempfile.TemporaryDirectory(prefix="mv-check-") as directory:
        base = Path(directory)
        home = base / "home"
        home.mkdir(mode=0o700)
        repo = base / "source"
        config = home / ".gitconfig"
        config.write_text("[user]\n name = Fixture\n email = test@example.invalid\n[init]\n defaultBranch = main\n")
        env = dict(PATH=os.environ["PATH"], HOME=str(home), LC_ALL="C.UTF-8", TZ="UTC",
                   GIT_CONFIG_GLOBAL=str(config), GIT_CONFIG_NOSYSTEM="1",
                   GIT_TERMINAL_PROMPT="0", GIT_ALLOW_PROTOCOL="file", PYTHONDONTWRITEBYTECODE="1",
                   XDG_DATA_HOME=str(home / ".local/share"), XDG_CONFIG_HOME=str(home / ".config"),
                   XDG_STATE_HOME=str(home / ".local/state"))
        # No local remotes, hooks, user configuration, private databases or untracked files.
        def git(root, *args, data=None):
            return subprocess.run(["git", "-C", str(root), *args], env=env, input=data,
                                  check=True, stdout=subprocess.PIPE).stdout

        if git(ROOT, "diff", "--name-only", "HEAD") or git(ROOT, "diff", "--cached", "--name-only", "HEAD"):
            raise RuntimeError("Commit or isolate source changes before running the release check")
        git(base, "init", "-q", "--template=", "-b", "main", str(repo))
        files = git(ROOT, "ls-tree", "-r", "-z", "HEAD")
        for entry in files.split(b"\0"):
            if not entry:
                continue
            meta, name = entry.split(b"\t", 1)
            mode, kind, oid = meta.decode().split()
            path = repo / name.decode()
            if (mode not in ("100644", "100755") or kind != "blob"
                    or not path.resolve().is_relative_to(repo) or ".git" in path.parts):
                raise ValueError("unexpected source entry")
            path.parent.mkdir(mode=0o700, exist_ok=True, parents=True)
            with path.open("xb") as target:
                target.write(git(ROOT, "cat-file", "blob", oid))
            path.chmod(0o700 if mode == "100755" else 0o600)
        git(repo, "add", "-f", "--", *[row.split(b"\t", 1)[1].decode() for row in files.split(b"\0") if row])
        if git(repo, "write-tree").strip() != git(ROOT, "rev-parse", "HEAD^{tree}").strip():
            raise ValueError("source tree mismatch")
        git(repo, "commit", "-qm", "Synthetic installation")

        def run(*args, writer=False):
            local = dict(env)
            if writer:
                local["PYTHONPATH"] = str(repo / "tools/git_writer")
            subprocess.run([sys.executable, "-B", *args], cwd=repo, env=local, check=True)

        run("tools/private_source.py", "--repo", ".")
        if suite in ("smoke", "all"):
            run("tools/synthetic_registry.py")
            run("megavault.py", "migrate")
            run("megavault.py", "validate")
            run("megavault.py", "codex-project-context", "23")
            (repo / "megavault.sqlite").unlink()  # exclusively created inside this temporary directory
        for key, args in SUITES.items():
            if suite in (key, "all"):
                print("Running", key, flush=True)
                run("-m", "unittest", "discover", *args, "-q", writer=key == "writer")
        if git(repo, "status", "--porcelain"):
            raise RuntimeError("the checks changed the test checkout")
        print("PASS", suite)


if __name__ == "__main__":
    os.umask(0o077)
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--suite", choices=["all", "smoke", *SUITES], default="smoke")
    check(parser.parse_args().suite)
