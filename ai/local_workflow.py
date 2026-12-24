"""Compact local workflow inventory, change planning and validation receipts."""

from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import json
import platform
import re
import shlex
import sqlite3
import subprocess
import sys
from pathlib import Path

from ai import workflow_receipts as archive
from ai.capsule_registry import (
    ARTIFACT_CANDIDATES,
    _changed_file_verification,
    _load_document,
    _normalize_argv,
)
from ai.project_scope import build_scope, github_remote_name
from ai.runtime_db import RUNTIME_DB
from ai.workflow_checks import execute, preflight
from ai.workflow_publication import publication, validate_receipt


MAPPED_CHECKS = ("test_targeted", "test_full", "lint")
CHECK_NAMES = (*MAPPED_CHECKS, "build")
UNIT_NAME = re.compile(r"[A-Za-z0-9_.:@-]+\.(?:service|timer)")
UNIT_PROPERTIES = ("Id", "LoadState", "ActiveState", "SubState", "UnitFileState")


def git(repo: Path, *args: str, optional: bool = False) -> str:
    result = subprocess.run(
        ["git", "--no-optional-locks", "-C", str(repo), *args],
        capture_output=True, text=True, errors="surrogateescape", timeout=25,
    )
    if result.returncode and not optional:
        raise ValueError(f"git {args[0]} failed in {repo} (exit {result.returncode})")
    return result.stdout if result.returncode == 0 else ""


def checkout(path: Path) -> Path:
    path = path.expanduser().resolve()
    if not path.is_dir() or git(path, "rev-parse", "--show-toplevel", optional=True).rstrip("\n") != str(path):
        raise ValueError(f"checkout unavailable or path is not its Git root: {path}")
    return path


def origin(repo: Path) -> str | None:
    url = git(repo, "remote", "get-url", "origin", optional=True).strip()
    return github_remote_name(url)


def manifest_at(repo: Path, paths: list[str]) -> tuple[str | None, dict]:
    for name in ARTIFACT_CANDIDATES["manifest"]:
        if name in paths:
            capsule = repo / name
            if capsule.is_symlink() or not capsule.is_file():
                raise ValueError(f"tracked capsule is missing or not a regular file: {name}")
            return name, _load_document(capsule)
    return None, {}


def tracked(repo: Path) -> list[str]:
    return sorted(set(git(repo, "ls-files", "-z", "--cached").rstrip("\0").split("\0")) - {""})


def inspect(row: dict) -> dict:
    summary = {**row, "head": None, "origin": None, "capsule": None, "checks": [],
               "legacy_workflows": [], "unit_files": []}
    if not row["worktree_path"] or not Path(row["worktree_path"]).expanduser().is_dir():
        return {**summary, "state": "UNAVAILABLE"}
    try:
        repo = checkout(Path(row["worktree_path"]))
        head = git(repo, "rev-parse", "--verify", "HEAD").strip()
        paths = tracked(repo)
        manifest, data = manifest_at(repo, paths)
        remote = origin(repo)
        if row.get("github_remote") and (remote or "").lower() != row["github_remote"].lower():
            return {**summary, "head": head, "state": "BLOCKED", "reason": "origin mismatch"}
        return {
            **summary,
            "head": head,
            "origin": remote,
            "capsule": manifest,
            "checks": [name for name in CHECK_NAMES if data.get("commands", {}).get(name, {}).get("argv")],
            "legacy_workflows": [
                p for p in paths if p.startswith(".github/workflows/") and p.endswith((".yml", ".yaml"))
            ],
            "unit_files": [p for p in paths if p.endswith((".service", ".timer"))],
            "state": "READY" if manifest else "NO_CAPSULE",
        }
    except (OSError, ValueError, TypeError, AttributeError, subprocess.TimeoutExpired) as exc:
        return {**summary, "state": "BLOCKED", "reason": type(exc).__name__}


def registered(db: Path, project: str | None = None) -> list[dict]:
    scope = build_scope(db)
    slugs = {p["project_id"]: p["slug"] for p in scope["projects"]}
    rows = [
        {**row, "project": slugs[row["project_id"]]}
        for row in scope["repositories"]
        if not project or slugs[row["project_id"]] == project or row["repository_id"] == project
    ]
    if project and not rows:
        raise ValueError(f"project or repository outside the active scope: {project}")
    return rows


def pick_checkout(args) -> Path:
    if args.repo:
        return checkout(args.repo)
    if not args.project:
        return checkout(Path(git(Path.cwd(), "rev-parse", "--show-toplevel").rstrip("\n")))
    candidates = {}
    for row in registered(args.db, args.project):
        candidate = row["worktree_path"]
        if candidate and Path(candidate).is_dir():
            candidates[Path(candidate).resolve()] = row["github_remote"]
    if len(candidates) != 1:
        raise ValueError("select a checkout explicitly with --repo or a repository ID")
    path, expected = candidates.popitem()
    path = checkout(path)
    if expected and (origin(path) or "").lower() != expected.lower():
        raise ValueError("checkout origin does not match the active registry")
    return path


def changed_paths(repo: Path, since: str) -> list[str]:
    diff = git(repo, "diff", "--no-renames", "--name-only", "-z", since, "--")
    staged = git(repo, "diff", "--cached", "--no-renames", "--name-only", "-z", since, "--")
    untracked = git(repo, "ls-files", "--others", "--exclude-standard", "-z")
    return sorted(set("\0".join((diff, staged, untracked)).split("\0")) - {""})


def plan(repo: Path, base: str) -> tuple[dict, dict]:
    head = git(repo, "rev-parse", "--verify", "HEAD").strip()
    base_commit = git(repo, "rev-parse", "--verify", "--end-of-options", f"{base}^{{commit}}").strip()
    since = git(repo, "merge-base", head, base_commit).strip()
    paths = changed_paths(repo, since)
    name, capsule = manifest_at(repo, tracked(repo))
    if not name:
        raise ValueError("no tracked project capsule; see the owner documentation")
    mappings, _ = _changed_file_verification(capsule, paths)
    commands = capsule.get("commands", {})
    return {
        "repo": str(repo), "head": head, "base": since, "capsule": name,
        "changed": paths,
        "mapped": list(dict.fromkeys(
            cmd for row in mappings for cmd in row["commands"] if isinstance(cmd, str)
        )),
        "unmapped": [row["changed_file"] for row in mappings if row["state"] != "pass"],
        "available": [key for key in CHECK_NAMES if commands.get(key, {}).get("argv")],
    }, commands


def source_snapshot(repo: Path) -> tuple[str, str, bool]:
    head = git(repo, "rev-parse", "--verify", "HEAD").strip()
    # Hash tracked differences without rendering file contents in the receipt.
    diff = git(repo, "diff", "--no-ext-diff", "--no-textconv", "--binary", "HEAD", "--")
    staged = git(repo, "diff", "--cached", "--no-ext-diff", "--no-textconv", "--binary", "HEAD", "--")
    untracked = git(repo, "ls-files", "--others", "--exclude-standard", "-z")
    digest = hashlib.sha256("\0".join((diff, staged, untracked)).encode(errors="surrogateescape")).hexdigest()
    return head, digest, bool(diff or staged or untracked)


def run_checks(repo: Path, report: dict, commands: dict, names: list[str],
               timeout: int, show_output: bool, *, expect_head: str | None = None,
               execution: str = "local", preflight_only: bool = False) -> dict:
    steps = []
    for name in dict.fromkeys(names):
        command = commands.get(name, {})
        argv = _normalize_argv(command.get("argv"), name)
        relative = Path(command.get("cwd", "."))
        cwd = (repo / relative).resolve()
        if relative.is_absolute() or not cwd.is_relative_to(repo) or not cwd.is_dir():
            raise ValueError(f"invalid working directory for {name}")
        steps.append((name, argv, cwd))
    before = source_snapshot(repo)
    if before[0] != report["head"]:
        raise ValueError("checkout HEAD changed during planning")
    if expect_head is not None and (before[0] != expect_head or before[2]):
        raise ValueError(f"expected a clean checkout at {expect_head}")
    if not steps:
        raise ValueError("no checks selected")
    remote = origin(repo)
    issues = [{"check": name, "reason": problem} for name, argv, cwd in steps
              if (problem := preflight(argv, cwd))]
    if source_snapshot(repo) != before or origin(repo) != remote:
        raise ValueError("checkout changed during preflight")
    if issues or preflight_only:
        return {"status": "BLOCKED" if issues else "READY", "head": before[0], "dirty": before[2],
                "source_unchanged": True, "preflight": issues,
                "checks": [], "not_run": [name for name, _, _ in steps]}
    results = []
    for name, argv, cwd in steps:
        result = execute(argv, cwd, timeout, show_output)
        results.append({"check": name, "argv": argv, "cwd": str(cwd.relative_to(repo)), **result})
        if result["exit_code"]:
            break
    unchanged = source_snapshot(repo) == before and origin(repo) == remote
    environment = platform.freedesktop_os_release()
    passed = "PASS_CLOUD" if execution == "cloud" else "PASS_LOCAL"
    return {
        "status": passed if unchanged and all(not r["exit_code"] for r in results) else "BLOCKED",
        "environment": {key: environment.get(key) for key in ("ID", "VERSION_ID")},
        "execution": execution, "origin": remote,
        "repo": str(repo), "head": before[0], "base": report["base"], "capsule": report["capsule"],
        "source_fingerprint": before[1],
        "dirty": before[2], "source_unchanged": unchanged, "checks": results,
        "not_run": [name for name, _, _ in steps[len(results):]],
    }


def verify(repo: Path, args) -> int:
    if args.history is not None:
        if args.workflow or args.expect_head is not None:
            raise ValueError("--history is separate from live publication verification")
        remote = origin(repo)
        if not remote:
            raise ValueError("GitHub origin required")
        if args.receipt:
            archive.import_receipt(repo, remote, args.history, args.receipt, git)
        items = archive.records(repo, remote, args.history)
        if not items:
            raise ValueError("no archived receipt for this repository and commit")
        result = {"status": "HISTORICAL", "origin": remote, "head": args.history, "receipts": items}
        output(result, args.json, [
            f"HISTORICAL {remote} {args.history}",
            *[f"{i['source']} {i['status']} " + (i.get("url") or ", ".join(i["checks"])) for i in items],
        ])
        return 0
    before = source_snapshot(repo)
    head, digest, dirty = before
    if dirty or (args.expect_head is not None and head != args.expect_head):
        raise ValueError("verification requires the expected clean commit")
    remote = origin(repo)
    if not remote:
        raise ValueError("GitHub origin required")
    receipt = None
    if args.receipt or not args.workflow:
        capsule, data = manifest_at(repo, tracked(repo))
        if args.receipt:
            if not capsule:
                raise ValueError("a tracked capsule is required for a receipt")
            receipt = validate_receipt(args.receipt, repo, remote, head, digest, capsule, data["commands"])
        elif capsule:
            receipt = archive.current(repo, remote, head, capsule, data["commands"])
    evidence = publication(remote, head, args.workflow, receipt)
    if source_snapshot(repo) != before or origin(repo) != remote:
        raise ValueError("checkout changed during publication verification")
    archive.record_actions(repo, evidence)
    output(evidence, args.json, [
        f"{evidence['status']} {evidence['origin']} {evidence['branch']} {head}",
        *([f"{receipt['status']} {', '.join(receipt['checks'])}"] if receipt else []),
        *[f"{a['workflow']} {a['conclusion'] or a['status']} {a['url']} "
          + ", ".join(f"{j['name']}={'verified' if j['verified'] else 'unverified'}" for j in a['jobs'])
          for a in evidence["actions"]],
    ])
    return 0 if evidence["status"] == "VERIFIED" else 2


def actions_setting(remote: str) -> dict:
    result = {"origin": remote, "enabled": None}
    try:
        setting = subprocess.run(
            ["gh", "api", "--method", "GET", f"repos/{remote}/actions/permissions", "--jq", ".enabled"],
            capture_output=True, text=True, timeout=25,
        )
        if not setting.returncode and setting.stdout.strip() in {"true", "false"}:
            return {**result, "enabled": setting.stdout.strip() == "true"}
        return {**result, "reason": f"settings unavailable (exit {setting.returncode})"}
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {**result, "reason": type(exc).__name__}


def output(result: dict, as_json: bool, lines: list[str]) -> None:
    print(json.dumps(result, ensure_ascii=True, sort_keys=True) if as_json else "\n".join(lines))


def inventory(args) -> int:
    rows = registered(args.db, args.project)
    rows.extend({"project": p.name, "repository_id": None, "worktree_path": str(p.expanduser())} for p in args.repo)
    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
        repos = list(pool.map(inspect, rows))
    repos.sort(key=lambda row: (row["project"], row["repository_id"] or ""))
    output({"repositories": repos}, args.json, [
        f"{row['project']} {row['repository_id'] or '-'} {(row['head'] or '-')[:12]} "
        f"{','.join(row['checks']) or row['state']} "
        f"yaml={len(row['legacy_workflows'])} units={len(row['unit_files'])}"
        for row in repos
    ])
    return 0


def settings(args) -> int:
    rows = registered(args.db, args.project)
    remotes = {row["github_remote"].lower(): row["github_remote"] for row in rows if row["github_remote"]}
    unresolved = [row["repository_id"] for row in rows if row["has_remote"] and not row["github_remote"]]
    for path in args.repo:
        try:
            remote = origin(checkout(path))
        except ValueError:
            remote = None
        if remote:
            remotes[remote.lower()] = remote
        else:
            unresolved.append(str(path))
    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
        observed = list(pool.map(actions_setting, sorted(remotes.values(), key=str.lower)))
    enabled = sum(r["enabled"] is True for r in observed)
    disabled = sum(r["enabled"] is False for r in observed)
    if not observed or unresolved or enabled + disabled != len(observed):
        status = "BLOCKED"
    elif enabled and disabled:
        status = "MIXED"
    else:
        status = "ENABLED" if enabled else "DISABLED"
    output({"status": status, "settings": observed, "unresolved": unresolved}, args.json, [
        f"{status} GitHub Actions enabled={enabled} disabled={disabled} total={len(observed)}",
        *[f"{r['origin']} {'enabled' if r['enabled'] is True else r.get('reason', 'unknown')}"
          for r in observed if r["enabled"] is not False],
        *[f"unresolved {item}" for item in unresolved],
    ])
    return 2 if status == "BLOCKED" else 0


def runtime(args) -> int:
    units = args.unit
    if units and (args.repo or args.project):
        raise ValueError("choose a checkout or explicit --unit names")
    if not units:
        units = {
            Path(path).name for path in tracked(pick_checkout(args))
            if path.endswith((".service", ".timer")) and not Path(path).stem.endswith("@")
        }
    if not units or any(not UNIT_NAME.fullmatch(unit) for unit in units):
        raise ValueError("specify exact service/timer names with --unit")
    scope = "user" if args.user else "system"
    command = ["systemctl", f"--{scope}", "show", "--no-pager",
               "--property=" + ",".join(UNIT_PROPERTIES), "--", *sorted(set(units))]
    result = subprocess.run(command, text=True, capture_output=True, timeout=25)
    if result.returncode:
        raise ValueError(f"systemctl {scope} show failed (exit {result.returncode})")
    rows = []
    for block in result.stdout.strip().split("\n\n"):
        properties = dict(line.split("=", 1) for line in block.splitlines() if "=" in line)
        rows.append({key: properties.get(key, "") for key in UNIT_PROPERTIES})
    if len(rows) != len(set(units)) or any(not row["Id"] for row in rows):
        raise ValueError("incomplete systemd readback")
    output({"scope": scope, "units": rows}, args.json, [
        f"{scope} {row['Id']} {row['LoadState']} {row['ActiveState']}/{row['SubState']} "
        f"{row['UnitFileState'] or '-'}" for row in rows
    ])
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", type=Path, default=RUNTIME_DB, help=argparse.SUPPRESS)
    sub = parser.add_subparsers(dest="mode", required=True)
    for name in ("inventory", "settings", "plan", "check", "verify", "runtime"):
        command = sub.add_parser(name)
        target = command.add_mutually_exclusive_group()
        target.add_argument("project", nargs="?", help="active project slug or repository ID")
        target.add_argument("--repo", type=Path, action="append" if name in {"inventory", "settings"} else "store",
                            default=[] if name in {"inventory", "settings"} else None)
        command.add_argument("--json", action="store_true")
        if name == "runtime":
            command.add_argument("--unit", action="append", help="exact local systemd service or timer")
            manager = command.add_mutually_exclusive_group(required=True)
            manager.add_argument("--user", action="store_true")
            manager.add_argument("--system", action="store_true")
        if name in {"plan", "check"}:
            command.add_argument("--base", default="HEAD")
        if name == "verify":
            command.add_argument("--workflow", action="append", default=[], help="required public push workflow file")
            command.add_argument("--history", metavar="SHA",
                                 help="read archived evidence offline for a full commit SHA")
            command.add_argument("--receipt", type=Path,
                                 help="trusted test receipt for live verification or import with --history")
            command.add_argument("--expect-head", help="full commit SHA to verify on the remote default branch")
        if name == "check":
            command.add_argument("--preflight", action="store_true", help="only inspect command prerequisites")
            selection = command.add_mutually_exclusive_group(required=True)
            selection.add_argument("--select", choices=CHECK_NAMES, action="append")
            selection.add_argument("--mapped", action="store_true",
                                   help="run mapped test/lint commands for a fully mapped diff")
            command.add_argument("--timeout", type=int, default=1200)
            command.add_argument("--show-output", action="store_true")
            command.add_argument("--receipt", type=Path)
            command.add_argument("--expect-head", help="Require a clean checkout of this full commit SHA")
            command.add_argument("--environment", choices=("local", "cloud"), default="local",
                                 help="Report the declared execution environment in the receipt")
    args = parser.parse_args(argv)
    try:
        if args.mode == "inventory":
            return inventory(args)
        if args.mode == "settings":
            return settings(args)
        if args.mode == "runtime":
            return runtime(args)
        repo = pick_checkout(args)
        if args.mode == "verify":
            return verify(repo, args)
        report, commands = plan(repo, args.base)
        if args.mode == "plan":
            output(report, args.json, [
                f"{report['head'][:12]} changes={len(report['changed'])} unmapped={len(report['unmapped'])}",
                f"mapped: {', '.join(report['mapped']) or '-'}",
                f"available: {', '.join(report['available']) or '-'}",
            ])
            return 0
        if args.preflight and args.receipt:
            raise ValueError("preflight cannot issue a test receipt")
        if args.timeout < 1:
            raise ValueError("--timeout must be positive")
        if args.expect_head is not None and not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", args.expect_head):
            raise ValueError("--expect-head requires a full commit SHA")
        if args.receipt and (args.receipt.expanduser().exists() or not args.receipt.expanduser().parent.is_dir()):
            raise ValueError("receipt path must be new and its directory must exist")
        selected = args.select
        if args.mapped:
            selected = report["mapped"]
            if not selected or report["unmapped"]:
                raise ValueError("no complete mapping for this diff; see plan and use --select")
            if set(selected) - (set(MAPPED_CHECKS) & set(report["available"])):
                raise ValueError("mapping requires an explicit selection; see plan and use --select")
        receipt = run_checks(repo, report, commands, selected, args.timeout, args.show_output,
                             expect_head=args.expect_head, execution=args.environment, preflight_only=args.preflight)
        if args.receipt:
            archive.save_receipt(args.receipt, receipt)
        archive.record_check(repo, receipt, commands)
        output(receipt, args.json, [
            f"{receipt['status']} {receipt['head']} {'working tree' if receipt['dirty'] else 'clean'}",
            *[f"{r['check']} {r['reason']}" for r in receipt.get("preflight", [])],
            *[f"exit={r['exit_code']} {r['check']} {r['reason'] or ''}" + (f" {shlex.join(r['argv'])}" if not args.receipt else "")
              for r in receipt["checks"]],
            *([f"receipt {args.receipt}"] if args.receipt else []),
            *([] if receipt["source_unchanged"] else ["checkout changed during validation"]),
            *[f"not run: {name}" for name in receipt["not_run"]],
        ])
        return 2 if receipt["status"] == "BLOCKED" else 0
    except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError,
            sqlite3.Error, subprocess.TimeoutExpired) as exc:
        output({"status": "BLOCKED", "reason": str(exc)}, args.json, [f"BLOCKED {exc}"])
        return 2
