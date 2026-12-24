"""Read-only deltas for a single public GitHub commit. No dispatch or write APIs."""
from __future__ import annotations

import hashlib
import re
import subprocess
import functools
import time
from pathlib import Path

from .git_actions_collect import api
from .observation_cache import cache, fingerprint

SAFE_LABEL = re.compile(r"(?:ubuntu-(?:latest|22\.04|24\.04|26\.04)|windows-(?:latest|2022|2025)|macos-(?:latest|14|15|26))\Z")
LOG_CLASSES = {
    "test_failure": rb"(?:AssertionError|FAILED \(|tests? failed|FAIL: )",
    "dependency": rb"(?:ModuleNotFoundError|Could not resolve |no matching distribution)",
    "timeout": rb"(?:timed out|timeout exceeded|TimeoutError)",
    "permissions": rb"(?:Permission denied|not accessible by integration)",
    "compiler": rb"(?:SyntaxError|Compilation failed|error TS\d+)",
    "exit": rb"(?:exit code [1-9]\d*|Process completed with exit code [1-9])",
}


def positive(value):
    if type(value) is not int or value <= 0:
        raise ValueError("invalid_actions_identifier")
    return value


def token(text):
    if not isinstance(text, str) or not re.fullmatch(r"[a-z0-9_]{1,60}", text):
        raise ValueError("invalid_status")
    return text


def listing(fetch, path, key):
    """Reject changed, truncated and duplicated pages, including GitHub's 1000 cap."""
    rows, seen, size = [], set(), None
    sep = "&" if "?" in path else "?"
    for page in range(1, 11):
        data = fetch(f"{path}{sep}per_page=100&page={page}")
        if (not isinstance(data, dict) or data.get("error")
                or type(data.get("total_count")) is not int or not isinstance(data.get(key), list)):
            raise ValueError("actions_api_unavailable")
        if size is None:
            size = data["total_count"]
        if not 0 <= size <= 1000 or size != data["total_count"]:
            raise ValueError("unstable_actions_listing")
        for item in data[key]:
            if not isinstance(item, dict) or positive(item.get("id")) in seen:
                raise ValueError("ambiguous_actions_listing")
            seen.add(item["id"])
            rows.append(item)
        if len(rows) == size:
            return sorted(rows, key=lambda x: x["id"])
        if len(data[key]) < 100:
            break
    raise ValueError("incomplete_actions_listing")


def log_summary(data):
    # Only allowlisted classes and counts can leave this function, never an arbitrary log line.
    if not isinstance(data, bytes) or not data.strip() or data.startswith(b"PK\x03\x04"):
        raise ValueError("empty_or_unreadable_log")
    return {"sha256": hashlib.sha256(data).hexdigest(), "bytes": len(data),
            "signals": [tag for tag, pattern in LOG_CLASSES.items() if re.search(pattern, data, re.I)]}


@functools.lru_cache(maxsize=1)
def _binary_flag():
    help_text = subprocess.run(["gh", "api", "--help"], capture_output=True, timeout=8)
    return ["--allow-escape-sequences"] if b"--allow-escape-sequences" in help_text.stdout else []


def read_log(endpoint):
    # gh can refuse raw ANSI even on a pipe. Binary stdout is always a pipe, never a TTY.
    # Never relay either stream, even on failure. Only log_summary's allowlist is emitted.
    proc = subprocess.run(["gh", "api", *_binary_flag(), endpoint],
                          stdin=subprocess.DEVNULL, capture_output=True, timeout=45)
    if proc.returncode:
        raise ValueError("log_unavailable")
    return proc.stdout


def jobs_for(run, fetch, base):
    rid, attempt = run["id"], run["run_attempt"]
    jobs = listing(fetch, f"{base}/actions/runs/{rid}/attempts/{attempt}/jobs", "jobs")
    result = []
    for job in jobs:
        if (job.get("run_id") != rid or job.get("run_attempt") != attempt
                or job.get("head_sha") != run["head_sha"]):
            raise ValueError("mismatched_job_or_attempt")
        labels = job.get("labels", [])
        standard = (isinstance(labels, list) and len(labels) == 1 and isinstance(labels[0], str)
                    and SAFE_LABEL.fullmatch(labels[0]) is not None)
        result.append(dict(id=job["id"], status=token(job.get("status")),
                           conclusion=token(job["conclusion"]) if job.get("conclusion") else None,
                           standard_label=standard))
    return result


def normalized(raw, sha):
    if raw.get("head_sha") != sha:
        raise ValueError("mismatched_commit")
    return dict(id=positive(raw["id"]), workflow_id=positive(raw.get("workflow_id")),
                event=token(raw.get("event")), head_sha=sha,
                run_attempt=positive(raw.get("run_attempt")), status=token(raw.get("status")),
                conclusion=token(raw["conclusion"]) if raw.get("conclusion") else None,
                updated_at=raw.get("updated_at"))


def run_delta(args, *, fetch=api, fetch_log=read_log, clock=time.time):
    repo, sha = args.repo, args.sha.lower()
    if not (re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9_][A-Za-z0-9._-]{0,99}", repo)
            and re.fullmatch(r"[0-9a-f]{40}", sha)):
        raise ValueError("supply_owner_repository_and_full_sha")
    base = "repos/" + repo
    info = fetch(base)
    if (not isinstance(info, dict) or info.get("visibility") != "public"
            or info.get("private") is not False or info.get("archived") is not False
            or str(info.get("full_name")).lower() != repo.lower()):
        raise ValueError("public_active_repository_required")
    scope = [positive(info.get("id")), repo.lower(), sha]
    with cache(args.state_dir, github=True) as store:
        previous = store.get("actions", scope) or {}
        now = int(clock())
        wait = previous.get("next_check", 0) - now
        if not args.refresh and 0 < wait <= 120 and previous.get("mode") == args.logs:
            return dict(repo=repo, sha=sha, status="DEFERRED", changed=[], removed=[],
                        retry_after=wait, checked=False, downloaded=0)
        data = listing(fetch, f"{base}/actions/runs?head_sha={sha}", "workflow_runs")
        runs = [normalized(row, sha) for row in data]
        current, changed = {}, []
        downloaded = reused = 0
        problems = []
        active = False
        for run in runs:
            rid = str(run["id"])
            before = previous.get("runs", {}).get(rid, {})
            old_jobs = before.get("jobs", [])
            terminal = run["status"] == "completed" and bool(run["conclusion"])
            if (terminal and before.get("run") == run and old_jobs
                    and all(j["status"] == "completed" and j["conclusion"] for j in old_jobs)):
                jobs = old_jobs
            else:
                jobs = jobs_for(run, fetch, base)
            complete = terminal and bool(jobs) and all(j["status"] == "completed" and j["conclusion"] for j in jobs)
            if not complete:
                active = True
            if (not jobs or any(not j["standard_label"] for j in jobs)
                    or any(j["status"] == "completed" and j["conclusion"] != "success" for j in jobs)
                    or (terminal and (not complete or run["conclusion"] != "success"
                                      or any(j["conclusion"] != "success" for j in jobs)))):
                problems.append(run["id"])
            same_attempt = (before.get("run", {}).get("run_attempt") == run["run_attempt"])
            old = {j["id"]: j for j in old_jobs} if same_attempt else {}
            updates = []
            for job in jobs:
                jid = job["id"]
                entry = {**job}
                requested = args.logs == "all" or (args.logs == "failures" and job["conclusion"] in {
                    "failure", "timed_out", "action_required", "startup_failure"})
                if (requested and job["standard_label"] and job["status"] == "completed"
                        and job["conclusion"] not in {None, "skipped"}):
                    key = [*scope, run["workflow_id"], run["event"], run["id"],
                           run["run_attempt"], jid, job["conclusion"]]
                    evidence = store.get("job-log", key)
                    if evidence is None:
                        try:
                            entry["log"] = log_summary(fetch_log(f"{base}/actions/jobs/{jid}/logs"))
                        except (OSError, ValueError, subprocess.SubprocessError):
                            entry["log"] = {"status": "UNAVAILABLE"}
                            problems.append(run["id"])
                        else:
                            store.put("job-log", key, entry["log"])
                            downloaded += 1
                    else:
                        reused += 1
                        if args.explain_cache:
                            entry["log"] = evidence
                if old.get(jid) != job or "log" in entry:
                    updates.append(entry)
            if updates or before.get("run") != run or set(old) != {j["id"] for j in jobs}:
                changed.append(dict(run={k: v for k, v in run.items() if k != "updated_at"},
                                    jobs=updates, removed_jobs=sorted(set(old)-{j["id"] for j in jobs}),
                                    url=f"https://github.com/{repo}/actions/runs/{rid}/attempts/{run['run_attempt']}"))
            current[rid] = {"run": run, "jobs": jobs}
        removed = sorted(int(r) for r in set(previous.get("runs", {}))-set(current))
        if removed:
            problems.extend(removed)
        status = ("NO_RUNS" if not current else "REVIEW" if problems else
                  "RUNNING" if active else "OBSERVED_SUCCESS")
        delay = 0
        if active or not current:
            delay = 5 if changed or not previous else min(120, max(5, previous.get("delay", 0)*2))
        snapshot = dict(runs=current, delay=delay, next_check=now+delay, mode=args.logs)
        store.put("actions", scope, snapshot)
        return dict(repo=repo, sha=sha, status=status, checked=True, changed=changed,
                    removed=removed, observed_runs=len(runs), review=sorted(set(problems)),
                    downloaded=downloaded, reused=reused, retry_after=delay,
                    snapshot=fingerprint(current))


def register(sub):
    p = sub.add_parser("delta", help="Read changes for one public workflow commit, no dispatch")
    p.add_argument("--repo", required=True, help="OWNER/REPOSITORY")
    p.add_argument("--sha", required=True, help="full commit SHA")
    p.add_argument("--state-dir", type=Path)
    p.add_argument("--logs", choices=("none", "failures", "all"), default="failures")
    p.add_argument("--explain-cache", action="store_true", help="Include cached safe summaries")
    p.add_argument("--refresh", action="store_true", help="Check status before the suggested delay")
