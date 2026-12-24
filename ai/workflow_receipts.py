"""Private, content-addressed workflow receipts. No logs, checkout paths or raw argv."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import stat
import tempfile
import time

from ai.capsule_registry import ARTIFACT_CANDIDATES, _normalize_argv, parse_document
from ai.workflow_publication import WORKFLOW, command_directory, read_receipt, validate_payload


SHA = re.compile(r"[a-f0-9]{40}|[a-f0-9]{64}")
TESTS = {"test_targeted", "test_full"}
CLEAN = hashlib.sha256(b"\0\0").hexdigest()


def digest(value) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def save_receipt(path: Path, receipt: dict) -> None:
    """Publish a complete file without replacing an earlier receipt."""
    path = path.expanduser()
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent, delete=False) as stream:
        temporary = Path(stream.name)
        try:
            json.dump(receipt, stream, sort_keys=True)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
            os.link(temporary, path)
        finally:
            temporary.unlink()


def _directory(repo: Path, remote: str, head: str, *, create=False) -> Path | None:
    parts = remote.lower().split("/")
    if (len(parts) != 2 or any(p in (".", "..") or not re.fullmatch(r"[a-z0-9_.-]+", p) for p in parts)
            or not SHA.fullmatch(head)):
        raise ValueError("expected a GitHub origin and full commit SHA")
    base = Path(os.getenv("XDG_DATA_HOME") or Path.home() / ".local/share")
    if not base.is_absolute() or base.resolve().is_relative_to(repo):
        raise ValueError("receipt storage must be outside the checkout")
    if create:
        base.mkdir(mode=0o700, parents=True, exist_ok=True)
    folder = base.resolve()
    for part in ("megavault", "workflow-receipts", *parts, head):
        folder /= part
        if folder.is_relative_to(repo):
            raise ValueError("receipt storage inside the checkout")
        if create:
            folder.mkdir(mode=0o700, exist_ok=True)
        try:
            meta = folder.lstat()
        except FileNotFoundError:
            if create:
                raise
            return None
        if not stat.S_ISDIR(meta.st_mode) or meta.st_uid != os.getuid() or meta.st_mode & 0o077:
            raise ValueError("unsafe workflow receipt directory")
    return folder


def _validate_item(item: dict) -> None:
    base = {"version", "origin", "head", "source", "status"}
    source = item["source"]
    if source == "github":
        ids = item["job_ids"]
        prefix = f"https://github.com/{item['origin']}/actions/runs/"
        if (set(item) != base | {"workflow", "url", "attempt", "branch", "job_ids"}
                or item["status"] != "success" or not WORKFLOW.fullmatch(item["workflow"])
                or not re.fullmatch(re.escape(prefix) + r"[1-9][0-9]*", item["url"].lower())
                or type(item["attempt"]) is not int or item["attempt"] <= 0
                or not isinstance(item["branch"], str) or not item["branch"]
                or not isinstance(ids, list) or not ids or len(ids) != len(set(ids))
                or any(type(i) is not int or i <= 0 for i in ids)):
            raise ValueError("invalid GitHub receipt")
        return
    if source == "check":
        base.add("recorded_ns")
        if type(item["recorded_ns"]) is not int or item["recorded_ns"] <= 0:
            raise ValueError("invalid receipt timestamp")
    names, codes, env = item["checks"], item["exit_codes"], item["environment"]
    if (source not in ("check", "legacy", "import")
            or set(item) != base | {"execution", "capsule", "environment", "checks", "exit_codes", "commands_sha256"}
            or item["capsule"] not in ARTIFACT_CANDIDATES["manifest"]
            or not re.fullmatch("[a-f0-9]{64}", item["commands_sha256"])
            or set(env) != {"ID", "VERSION_ID"} or not env["ID"]
            or any(v is not None and not re.fullmatch(r"[a-zA-Z0-9_.+-]{1,64}", v) for v in env.values())
            or not isinstance(names, list) or not TESTS.intersection(names) or len(set(names)) != len(names)
            or set(names) - TESTS - {"build", "lint"}
            or not isinstance(codes, list) or len(codes) != len(names) or any(type(c) is not int for c in codes)):
        raise ValueError("invalid test receipt")
    status = {"local": "PASS_LOCAL", "cloud": "PASS_CLOUD"}[item["execution"]]
    if item["status"] != ("BLOCKED" if any(codes) else status) or (any(codes) and source != "check"):
        raise ValueError("inconsistent receipt status")


def _load(path: Path, remote: str, head: str) -> dict:
    meta = path.lstat()
    if not stat.S_ISREG(meta.st_mode) or meta.st_uid != os.getuid() or meta.st_mode & 0o077:
        raise ValueError("unsafe archived receipt")
    item = read_receipt(path)
    if (item.get("version") != 1 or item.get("origin") != remote.lower() or item.get("head") != head
            or path.name != digest(item) + ".json"):
        raise ValueError("archived receipt identity or content mismatch")
    _validate_item(item)
    return item


def records(repo: Path, remote: str, head: str) -> list[dict]:
    folder = _directory(repo, remote, head)
    if folder is None:
        return []
    entries = [_load(p, remote, head) for p in folder.iterdir() if p.suffix == ".json"]
    return sorted(entries, key=lambda e: (e.get("recorded_ns", 0), digest(e)), reverse=True)


def _save(repo: Path, remote: str, head: str, fields: dict) -> None:
    item = {"version": 1, "origin": remote.lower(), "head": head, **fields}
    _validate_item(item)
    folder = _directory(repo, remote, head, create=True)
    path = folder / (digest(item) + ".json")
    try:
        save_receipt(path, item)
    except FileExistsError:
        # Concurrent writes and reimporting the same proof are idempotent.
        if _load(path, remote, head) != item:
            raise ValueError("conflicting workflow receipts")


def _compact(data: dict, source: str) -> dict:
    rows = data["checks"]
    env = data["environment"]
    return {"source": source, "status": data["status"], "execution": data["execution"],
            "environment": {k: env.get(k) for k in ("ID", "VERSION_ID")},
            "capsule": data["capsule"], "checks": [r["check"] for r in rows],
            "exit_codes": [r["exit_code"] for r in rows],
            "commands_sha256": digest([[r["check"], r["argv"], r["cwd"]] for r in rows])}


def record_check(repo: Path, data: dict, commands: dict) -> None:
    remote = data.get("origin")
    if (not remote or data.get("dirty") is not False or data.get("source_unchanged") is not True
            or not any(row["check"] in TESTS for row in data["checks"])):
        return
    if data["status"] != "BLOCKED":
        validate_payload(data, repo, remote, data["head"], CLEAN, data["capsule"], commands)
    _save(repo, remote, data["head"], {**_compact(data, "check"), "recorded_ns": time.time_ns()})


def record_actions(repo: Path, proof: dict) -> None:
    # Remember only successful published push observations. Never replay these as live CI.
    if proof["status"] == "VERIFIED":
        for run in proof["actions"]:
            _save(repo, proof["origin"], proof["head"],
                  {"source": "github", "status": "success", "workflow": run["workflow"],
                   "url": run["url"], "attempt": run["attempt"], "branch": proof["branch"],
                   "job_ids": [job["id"] for job in run["jobs"]]})


def current(repo: Path, remote: str, head: str, capsule: str, commands: dict) -> dict | None:
    # Imported receipts don't carry an authoritative execution time. Only fresh
    # runner records participate in automatic live verification.
    item = next((e for e in records(repo, remote, head) if e["source"] == "check"), None)
    if not item:
        return None
    if item["status"] == "BLOCKED":
        raise ValueError("latest test for this commit failed")
    names = item["checks"]
    expected = []
    for name in names:
        cmd = commands[name]
        expected.append([name, _normalize_argv(cmd["argv"], name), str(command_directory(repo, cmd, False))])
    if (item["status"] not in ("PASS_LOCAL", "PASS_CLOUD") or not TESTS.intersection(names)
            or item["capsule"] != capsule or item["exit_codes"] != [0] * len(names)
            or item["commands_sha256"] != digest(expected)):
        raise ValueError("archived checks do not match the current capsule")
    return {"status": item["status"], "checks": names, "source": "archive"}


def import_receipt(repo: Path, remote: str, head: str, path: Path, git) -> None:
    """Check a trusted receipt against the committed manifest, without checkout."""
    _directory(repo, remote, head)
    data = read_receipt(path)
    source = "import"
    if "origin" not in data:
        # Old writer receipts recorded the workspace, but no remote. Match
        # only this repository's dedicated writer directory or canonical path.
        old = Path(data["repo"])
        from . import installation
        root = installation.writer_layout().get("worktree_root", Path.home() / ".local/share/megavault/worktrees")
        if (old != repo and (old.parent.parent != root or ".." in old.parts
                             or old.parent.name.lower() != remote.lower().replace("/", "_"))):
            raise ValueError("unconfirmed legacy receipt origin")
        data["origin"] = remote
        source = "legacy"

    def read_git(*args):
        return git(repo, "--no-lazy-fetch", "--no-replace-objects", *args)

    if read_git("cat-file", "-t", head).strip() != "commit":
        raise ValueError("historical SHA is not a commit")
    names = ARTIFACT_CANDIDATES["manifest"]
    tree = read_git("ls-tree", "-l", head, "--", *names)
    files = {line.split("\t")[1]: line.split("\t")[0].split() for line in tree.splitlines()}
    name = next((n for n in names if n in files), None)
    if not name or files[name][0] not in ("100644", "100755") or int(files[name][3]) > 1024 * 1024:
        raise ValueError("missing or unsafe historical capsule")
    raw = read_git("cat-file", "blob", files[name][2])
    commands = parse_document(Path(name), raw)["commands"]
    validate_payload(data, repo, remote, head, CLEAN, name, commands, historical=True)
    _save(repo, remote, head, _compact(data, source))
