#!/usr/bin/env python3
"""Check exact Git blobs or construct a private, single-root release candidate.

No network, publication, or assertion of rights. Diagnostics omit paths and text.
"""
from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import subprocess
import sys
import tempfile
import unicodedata

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from ai import private_storage as storage

LIMIT = 4 * 1024 * 1024
MAGIC = (b"SQLite format 3\0", b"\x37\x7f\x06\x82", b"\x37\x7f\x06\x83",
         b"\xd9\xd5\x05\xf9\x20\xa1\x63\xd7")
PRIVATE_DIRS = {"private", "backup", "backups", "exports", "snapshots", "logs", "secrets",
                ".runtime", ".ssh", "cookies", "browser-profile", "sessions", "native-sessions"}
PRIVATE_FILES = re.compile(
    r"(?:\.(?:sqlite(?:3|db)?|db[23]?|s3db)(?:$|[-.])|"
    r"\.(?:bak|backup|dump|shm|wal|journal|log|session|pfx|p12|pem|key|ovpn|kdbx|"
    r"csv|tsv|jsonl|zip|tar|gz|bz2|xz|7z|rar|bundle|mp4|m4a|wav|mp3|mov|jpe?g|heic|"
    r"pdf|xlsx?|docx?|gpx|kml|fit)(?:$|\.)|"
    r"^(?:cookies|session|credentials|account|private|id_rsa|id_ed25519)(?:$|[.-]))", re.I)
ADDRESS = re.compile(r"(?<![\d.])(?:10\.\d{1,3}|192\.168|172\.(?:1[6-9]|2\d|3[01]))\."
                     r"\d{1,3}\.\d{1,3}(?![\d.])")
HOME = re.compile(r"(?i)(?:/home/|/Users/|[A-Z]:[\\/]Users[\\/])[\w.-]+(?:[/\\]|$)")
EMAIL = re.compile(r"(?i)(?<![\w.+-])(?!git@github\.com:)[\w.+-]+@(?!(?:[\w.-]{1,253}\.)?example\.(?:com|org|net|invalid)(?![\w.-])|"
                   r"(?:[\w.-]{1,253}\.)?noreply\.github\.com(?![\w.-])|[\w.-]{1,253}\.invalid(?![\w.-]))[\w.-]{1,253}\.[a-z]{2,}\b")
SECRET = re.compile(r"(?i)-----BEGIN (?:[\w ]+ )?PRIVATE KEY-----|"
                    r"\b(?:gh[pousr]_|github_pat_|sk-(?:proj-)?)\w[-\w]{15,}|"
                    r"(?<!\w)(?:token|password|api[_-]?key|secret|session[_-]?cookie)\s*['\"]?\s*[:=]\s*"
                    r"['\"][^{}$'\"\s]{8,}['\"]|https?://[^/\s@]+:[^/\s@]+@")
PERSONAL = re.compile(
    r"(?i)\b(?:chat_id|telegram_id|discord_id|phone|phone_number|serial_number|"
    r"authorized_user_id)\b['\"]?\s*[:=]\s*['\"]?[-+]?\d{6,}|"
    r"\b(?:lat(?:itude)?|lon(?:gitude)?|lng)\b['\"]?\s*[:=]\s*['\"]?[+-]?\d{1,3}\.\d{4,}")
ROLES = {"code", "schema", "migration", "synthetic", "example", "documentation", "license"}
FIXED_NAME = "Source review"
FIXED_EMAIL = "release@example.invalid"


def git(root: Path, *args, data=None):
    """Use plumbing only, without caller Git overrides, filters, hooks or HTTP."""
    env = {"PATH": os.defpath, "LC_ALL": "C", "GIT_CONFIG_NOSYSTEM": "1",
           "GIT_CONFIG_GLOBAL": os.devnull, "GIT_TERMINAL_PROMPT": "0",
           "GIT_NO_REPLACE_OBJECTS": "1", "GIT_NO_LAZY_FETCH": "1", "GIT_ALLOW_PROTOCOL": "",
           "GIT_AUTHOR_NAME": FIXED_NAME, "GIT_AUTHOR_EMAIL": FIXED_EMAIL,
           "GIT_COMMITTER_NAME": FIXED_NAME, "GIT_COMMITTER_EMAIL": FIXED_EMAIL}
    proc = subprocess.run(["git", "-c", "core.hooksPath=" + os.devnull, "-c", "core.fsmonitor=false",
                           "-c", "commit.gpgSign=false", *args], cwd=root, env=env, input=data,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=90)
    if proc.returncode:
        raise ValueError("Git plumbing failed")
    return proc.stdout


def relative(name: str):
    parts = name.split("/")
    if (not name or "\\" in name or ":" in name or
            any(not part or part.casefold() in (".", "..", ".git") or part.endswith((" ", "."))
                or any(unicodedata.category(c).startswith("C") for c in part) for part in parts)):
        raise ValueError("Non-portable path")
    return PurePosixPath(name)


def path_reason(name, *, release=False):
    path = relative(name)
    leaf = path.name.casefold()
    parts = {piece.casefold() for piece in path.parts}
    if (leaf.startswith(".env") and leaf not in (".env.example", ".env.sample")
            or any(part.casefold().startswith(".env") for part in path.parts[:-1])
            or parts.intersection(PRIVATE_DIRS) or PRIVATE_FILES.search(leaf)
            or leaf.endswith(("-wal", "-journal", "-shm"))
            or leaf in (".netrc", ".npmrc", ".pypirc", ".git-credentials", "auth.json", "state.json")):
        return "private_path"
    if release and parts.intersection({".github", ".gitmodules", ".gitattributes", ".megavault",
                                       ".gitconfig", ".lfsconfig", "project-capsule.yaml"}):
        return "review_separately"
    return None


def inspect(name, data, *, release=False):
    if data.startswith(MAGIC):
        return "database_header"
    reason = path_reason(name, release=release)
    if reason:
        return reason
    if len(data) > LIMIT:
        return "size_review"
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return "binary_review"
    if "\x00" in text or text.startswith("version https://git-lfs.github.com/spec/"):
        return "binary_review"
    for pattern, category in ((SECRET, "credential"), (PERSONAL, "personal_value"),
                              (HOME, "local_home"), (EMAIL, "email"), (ADDRESS, "private_address")):
        if pattern is EMAIL and "@" not in name and "@" not in text:
            continue
        if pattern.search(name + "\n" + text):
            return category
    return None


def entries(root, changed_only=False):
    names = None
    if changed_only:
        names = set(git(root, "diff", "--cached", "--no-ext-diff", "--no-textconv", "--no-renames",
                        "--diff-filter=ACMTU", "--name-only", "-z").split(b"\0"))
    for entry in git(root, "ls-files", "-s", "-z").split(b"\0"):
        if not entry:
            continue
        meta, raw = entry.split(b"\t", 1)
        if names is not None and raw not in names:
            continue
        mode, oid, stage = meta.decode("ascii").split()
        if stage != "0":
            raise ValueError("Unmerged index")
        name = raw.decode("utf-8")
        relative(name)
        yield name, mode, oid


def blob(root, oid):
    if not re.fullmatch(r"[a-f0-9]{40}|[a-f0-9]{64}", oid):
        raise ValueError("Invalid object identifier")
    if int(git(root, "cat-file", "-s", oid)) > LIMIT:
        raise ValueError("Object requires separate review")
    return git(root, "cat-file", "blob", oid)


def check(root, *, changed_only=False):
    findings = Counter()
    seen = set()
    count = 0
    for name, mode, oid in entries(root, changed_only):
        count += 1
        key = unicodedata.normalize("NFC", name).casefold()
        if key in seen:
            findings["case_collision"] += 1
        seen.add(key)
        if mode not in ("100644", "100755"):
            findings["special_entry"] += 1
            continue
        reason = path_reason(name)
        if not reason:
            if int(git(root, "cat-file", "-s", oid)) > LIMIT:
                reason = "size_review"
            else:
                reason = inspect(name, blob(root, oid))
        if reason:
            findings[reason] += 1
    return {"checked": count, "findings": dict(findings)}


def approved(root, manifest):
    if not isinstance(manifest, dict) or set(manifest) != {"revision", "files"}:
        raise ValueError("Expected revision and files")
    head = git(root, "rev-parse", "--verify", "HEAD").decode().strip()
    if head != manifest["revision"] or git(root, "diff", "--cached", "--no-ext-diff", "--no-textconv",
                                            "--name-only", "-z", "HEAD"):
        raise ValueError("Review does not match the index and HEAD")
    selected = manifest["files"]
    if not isinstance(selected, list) or not selected:
        raise ValueError("No reviewed files")
    index = {name: (mode, oid) for name, mode, oid in entries(root)}
    seen = set()
    for item in selected:
        if not isinstance(item, dict) or set(item) != {"path", "sha256", "role", "mode"}:
            raise ValueError("Incomplete review")
        name, role = item["path"], item["role"]
        key = unicodedata.normalize("NFC", name).casefold()
        if key in seen or name not in index or role not in ROLES:
            raise ValueError("Not a unique indexed source")
        seen.add(key)
        mode, oid = index[name]
        if mode not in ("100644", "100755") or mode != item["mode"]:
            raise ValueError("Incorrect file mode")
        data = blob(root, oid)
        if hashlib.sha256(data).hexdigest() != item["sha256"] or inspect(name, data, release=True):
            raise ValueError("Unexpected content")
        yield name, mode, data


def verify_candidate(tree, manifest):
    head = git(tree, "rev-parse", "--verify", "HEAD").decode().strip()
    if (git(tree, "rev-list", "--all", "--parents").decode().splitlines() != [head] or
            git(tree, "for-each-ref", "--format=%(refname)").splitlines() != [b"refs/heads/main"] or
            git(tree, "remote").strip() or (tree / ".git/objects/info/alternates").exists() or
            git(tree, "show", "-s", "--format=%an|%ae|%cn|%ce", head).decode().strip()
            != "|".join([FIXED_NAME, FIXED_EMAIL] * 2)):
        raise ValueError("Candidate history or identity mismatch")
    if git(tree, "fsck", "--full", "--strict", "--no-reflogs", "--unreachable").strip():
        raise ValueError("Unexpected objects")
    source = dict(manifest, revision=head)
    actual = list(approved(tree, source))
    if len(actual) != sum(1 for _ in entries(tree)):
        raise ValueError("Unexpected tracked entries")
    files = {f.relative_to(tree).as_posix() for f in tree.rglob("*")
             if ".git" not in f.relative_to(tree).parts and (f.is_symlink() or not f.is_dir())}
    if files != {name for name, _, _ in actual}:
        raise ValueError("Unexpected working tree contents")
    for name, mode, raw in actual:
        file = tree / name
        info = file.lstat()
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or file.resolve() != file
                or file.read_bytes() != raw or bool(info.st_mode & 0o111) != (mode == "100755")):
            raise ValueError("Materialized tree mismatch")
    return head


def candidate(root, manifest, target):
    """Build only a private candidate. Git objects are written from reviewed bytes."""
    target = storage.outside_git(target)
    storage.private_dir(target.parent)
    if os.path.lexists(target):
        raise FileExistsError("Use a new private destination")
    with tempfile.TemporaryDirectory(dir=target.parent) as tmp:
        tree = Path(tmp) / "source"
        tree.mkdir(mode=0o700)
        git(tree, "init", "--template=", "-q", "--initial-branch=main")
        for name, mode, data in approved(root, manifest):
            path = tree / name
            path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
            with path.open("xb") as file:
                os.fchmod(file.fileno(), 0o700 if mode == "100755" else 0o600)
                file.write(data)
            oid = git(tree, "hash-object", "--no-filters", "-w", "--stdin", data=data).decode().strip()
            git(tree, "update-index", "--add", "--cacheinfo", mode, oid, name)
        tree_id = git(tree, "write-tree").decode().strip()
        head = git(tree, "commit-tree", tree_id, "-m", "Initial reviewed source").decode().strip()
        git(tree, "update-ref", "refs/heads/main", head)
        verify_candidate(tree, manifest)
        tree.rename(target)
    return verify_candidate(target, manifest)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, default=Path.cwd())
    parser.add_argument("--changed-only", action="store_true")
    parser.add_argument("--review", type=Path)
    parser.add_argument("--candidate", type=Path)
    args = parser.parse_args()
    os.umask(0o077)
    try:
        root = args.repo.absolute()
        if git(root, "rev-parse", "--show-prefix").strip():
            raise ValueError("Use repository root")
        if args.review or args.candidate:
            if not (args.review and args.candidate) or args.changed_only:
                raise ValueError("Candidate and review required")
            manifest = json.loads(storage.private_file(args.review).read_bytes())
            commit = candidate(root, manifest, args.candidate)
            print(json.dumps({"local_only": True, "root_commit": commit, "files": len(manifest["files"])}))
            return 0
        result = check(root, changed_only=args.changed_only)
        print(json.dumps(result, sort_keys=True))
        return int(bool(result["findings"]))
    except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError) as exc:
        print(json.dumps({"status": "blocked", "category": type(exc).__name__}), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
