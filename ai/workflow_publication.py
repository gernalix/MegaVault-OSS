"""Read-only evidence for a publication on the default GitHub branch."""

from __future__ import annotations

import json
from pathlib import Path
import re
import subprocess
from urllib.parse import quote, urlencode

from ai.capsule_registry import _normalize_argv


# Fail closed on custom or larger runner labels. This command never dispatches a run.
STANDARD = re.compile(r"ubuntu-(?:latest|\d\d\.\d\d)(?:-arm)?|windows-(?:latest|\d{4})|macos-(?:latest|\d+)(?:-intel)?")
WORKFLOW = re.compile(r"[A-Za-z0-9_.-]+\.ya?ml")


def read_api(endpoint: str) -> dict:
    try:
        result = subprocess.run(
            ["gh", "api", "--hostname", "github.com", "--method", "GET", endpoint],
            stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=25,
        )
        if result.returncode == 0:
            data = json.loads(result.stdout)
            if isinstance(data, dict):
                return data
    except (OSError, ValueError, subprocess.TimeoutExpired):
        pass
    raise ValueError("GitHub readback unavailable or incomplete")


def complete_page(endpoint: str, key: str) -> list:
    data = read_api(endpoint + ("&" if "?" in endpoint else "?") + "per_page=100")
    rows = data.get(key)
    if (not isinstance(rows, list) or not rows or len(rows) != data.get("total_count")
            or any(not isinstance(r, dict) or type(r.get("id")) is not int or r["id"] <= 0 for r in rows)
            or len({r["id"] for r in rows}) != len(rows)):
        raise ValueError(f"missing or incomplete {key}")
    return rows


def success(item: dict) -> bool:
    return item.get("status") == "completed" and item.get("conclusion") == "success"


def workflow(remote: str, branch: str, head: str, name: str) -> dict:
    if not WORKFLOW.fullmatch(name):
        raise ValueError("expected a workflow file name")
    base = f"repos/{remote}/actions"
    query = urlencode({"head_sha": head, "event": "push", "branch": branch})
    runs = complete_page(f"{base}/workflows/{name}/runs?{query}", "workflow_runs")
    run = max(runs, key=lambda row: row["id"])
    run_id, attempt = run["id"], run.get("run_attempt")
    url = f"https://github.com/{remote}/actions/runs/{run_id}"
    if (run.get("path") != f".github/workflows/{name}" or run.get("event") != "push"
            or run.get("head_branch") != branch or run.get("head_sha") != head
            or any(run[key]["full_name"] != remote for key in ("repository", "head_repository"))
            or run.get("html_url") != url or type(attempt) is not int or attempt < 1):
        raise ValueError(f"{name} run identity mismatch")
    evidence = {"workflow": name, "url": url, "attempt": attempt, "status": run.get("status"),
                "conclusion": run.get("conclusion"), "jobs": [], "verified": False}
    if not success(run):
        return evidence
    jobs = complete_page(f"{base}/runs/{run_id}/attempts/{attempt}/jobs", "jobs")
    for job in jobs:
        if (job.get("run_id") != run_id or job.get("run_attempt") != attempt
                or job.get("head_sha") != head or job.get("head_branch") != branch or not job.get("name")):
            raise ValueError(f"{name} job identity mismatch")
        labels, steps = job.get("labels"), job.get("steps")
        standard = (job.get("runner_group_name") == "GitHub Actions" and isinstance(labels, list)
                    and len(labels) == 1 and bool(STANDARD.fullmatch(labels[0])))
        checked = isinstance(steps, list) and bool(steps) and all(success(step) for step in steps)
        evidence["jobs"].append({"id": job["id"], "name": job["name"], "status": job.get("status"),
                                 "conclusion": job.get("conclusion"), "standard_runner": standard,
                                 "verified": standard and checked and success(job)})
    evidence["verified"] = all(job["verified"] for job in evidence["jobs"])
    return evidence


def validate_receipt(path: Path, repo: Path, remote: str, head: str, digest: str,
                     capsule: str, commands: dict) -> dict:
    return validate_payload(read_receipt(path), repo, remote, head, digest, capsule, commands)


def read_receipt(path: Path) -> dict:
    path = path.expanduser()
    if path.is_symlink() or not path.is_file() or path.stat().st_size > 1024 * 1024:
        raise ValueError("invalid receipt file")
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("invalid receipt object")
    return data


def validate_payload(data: dict, repo: Path, remote: str, head: str, digest: str,
                     capsule: str, commands: dict, *, historical: bool = False) -> dict:
    kind = data.get("execution")
    required = {"local": "PASS_LOCAL", "cloud": "PASS_CLOUD"}
    if (kind not in required or data.get("status") != required[kind]
            or data.get("head") != head or data.get("origin") != remote
            or not data.get("environment", {}).get("ID") or not Path(data.get("repo", "")).is_absolute()
            or data.get("capsule") != capsule or data.get("source_fingerprint") != digest
            or data.get("dirty") is not False or data.get("source_unchanged") is not True
            or data.get("not_run") != [] or not isinstance(data.get("checks"), list)):
        raise ValueError("receipt does not attest this clean commit")
    names = []
    for item in data["checks"]:
        name = item["check"]
        command = commands.get(name, {})
        cwd = command_directory(repo, command, historical)
        if (name in names or item.get("argv") != _normalize_argv(command.get("argv"), name)
                or item.get("cwd") != str(cwd) or item.get("reason") is not None
                or type(item.get("exit_code")) is not int or item["exit_code"] != 0):
            raise ValueError("receipt check failed or does not match the capsule")
        names.append(name)
    if not {"test_targeted", "test_full"}.intersection(names):
        raise ValueError("receipt contains no test")
    return {"status": data["status"], "checks": names}


def command_directory(repo: Path, command: dict, historical: bool) -> Path:
    relative = Path(command.get("cwd", "."))
    if relative.is_absolute() or (historical and ".." in relative.parts):
        raise ValueError("invalid receipt working directory")
    # Old commits must not depend on symlinks in today's checkout.
    return relative if historical else (repo / relative).resolve().relative_to(repo)


def publication(remote: str, head: str, workflows: list[str], receipt: dict | None) -> dict:
    if not remote or any(part in ("", ".", "..") for part in remote.split("/")):
        raise ValueError("GitHub origin required")
    base = f"repos/{remote}"
    info = read_api(base)
    branch, canonical = info.get("default_branch"), info.get("full_name")
    if (not branch or canonical.lower() != remote.lower() or info.get("visibility") not in ("private", "public")
            or info.get("private") is not (info["visibility"] == "private")):
        raise ValueError("GitHub repository identity or visibility unknown")
    if info["private"] and workflows:
        raise ValueError("private repository requires a test receipt without Actions")
    if not info["private"] and not workflows:
        raise ValueError("select the required public push workflow with --workflow")
    if not workflows and not receipt:
        raise ValueError("supply a clean test receipt with --receipt")
    ref = read_api(f"{base}/git/ref/heads/{quote(branch)}")
    if (ref.get("ref") != f"refs/heads/{branch}" or ref["object"].get("type") != "commit"
            or ref["object"].get("sha") != head):
        raise ValueError("remote default branch differs from the checked commit")
    actions = [workflow(canonical, branch, head, name) for name in dict.fromkeys(workflows)]
    return {"status": "VERIFIED" if all(item["verified"] for item in actions) else "BLOCKED",
            "origin": canonical, "head": head, "branch": branch, "actions": actions, "receipt": receipt}
