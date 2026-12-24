#!/usr/bin/env python3
"""Fail-closed fast-forward updater for the canonical MegaVault checkout."""

from __future__ import annotations

import fcntl
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from ai.runtime_db import (
    COMPATIBILITY_DB,
    RUNTIME_DB,
    cutover_runtime_database,
)

CANONICAL_REPO = Path.home() / "MegaVault"
CANONICAL_BRANCH = "master"
LOCK_PATH = Path.home() / ".local" / "state" / "megavault" / "canonical-update.lock"
OPERATION_MARKERS = (
    "MERGE_HEAD",
    "CHERRY_PICK_HEAD",
    "REVERT_HEAD",
    "rebase-merge",
    "rebase-apply",
    "sequencer",
)
PRESERVED_UNTRACKED_PATHS = ("reports/", "tools/git_inventory.py")


class UpdateBlocked(RuntimeError):
    pass


def git(repo: Path, *args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    result = subprocess.run(
        ["git", "-C", str(repo), *args],
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    if check and result.returncode:
        detail = (result.stderr or result.stdout).strip().replace("\n", " ")[:300]
        raise UpdateBlocked(f"git_{args[0]}_failed:{detail}")
    return result


def operation_in_progress(repo: Path) -> str | None:
    for marker in OPERATION_MARKERS:
        location = git(repo, "rev-parse", "--git-path", marker).stdout.strip()
        if location and Path(location).exists():
            return marker
    if git(repo, "ls-files", "-u").stdout:
        return "unmerged-index"
    return None


def verify_preserved_untracked(repo: Path) -> None:
    paths = git(repo, "ls-files", "--others", "--exclude-standard", "-z").stdout.split("\0")
    unexpected = sorted(
        path for path in paths if path and not any(
            path == allowed.rstrip("/") or path.startswith(allowed)
            for allowed in PRESERVED_UNTRACKED_PATHS
        )
    )
    if unexpected:
        raise UpdateBlocked("unexpected_untracked:" + ",".join(unexpected[:10]))


def validate(repo: Path, *, preserve_untracked: bool = False) -> None:
    env = os.environ.copy()
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    result = subprocess.run(
        [sys.executable, str(repo / "megavault.py"), "validate", *(["--preserve-untracked"] if preserve_untracked else [])],
        cwd=repo,
        env=env,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    if result.returncode:
        detail = (result.stderr or result.stdout).strip().replace("\n", " ")[:300]
        raise UpdateBlocked(f"validation_failed:{detail}")
    with sqlite3.connect(f"file:{repo / 'megavault.sqlite'}?mode=ro", uri=True) as conn:
        if conn.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
            raise UpdateBlocked("sqlite_integrity_failed")
        if conn.execute("PRAGMA foreign_key_check").fetchall():
            raise UpdateBlocked("sqlite_foreign_keys_failed")


def guard_prompt_snapshot(repo: Path) -> None:
    """Reject a Git database replacement that forgets permanent prompt identities."""
    live = sqlite3.connect(f"file:{repo / 'megavault.sqlite'}?mode=ro", uri=True)
    try:
        if not live.execute("SELECT 1 FROM sqlite_master WHERE name='prompt_codex'").fetchone():
            return
        live.row_factory = sqlite3.Row
        rows = live.execute("SELECT * FROM prompt_codex").fetchall()
        seq = live.execute("SELECT seq FROM sqlite_sequence WHERE name='prompt_codex'").fetchone()
        blob = subprocess.run(["git","-C",str(repo),"show",f"origin/{CANONICAL_BRANCH}:megavault.sqlite"],capture_output=True,check=True).stdout
        with tempfile.TemporaryDirectory() as directory:
            candidate = Path(directory)/"incoming.sqlite"; candidate.write_bytes(blob)
            incoming = sqlite3.connect(f"file:{candidate}?mode=ro",uri=True)
            try:
                incoming.row_factory = sqlite3.Row
                if not incoming.execute("SELECT 1 FROM sqlite_master WHERE name='prompt_codex'").fetchone():
                    raise UpdateBlocked("incoming_database_loses_prompt_schema")
                high = incoming.execute("SELECT seq FROM sqlite_sequence WHERE name='prompt_codex'").fetchone()
                if seq and (not high or high[0]<seq[0]):
                    raise UpdateBlocked("incoming_database_lowers_prompt_sequence")
                for row in rows:
                    other = incoming.execute("SELECT * FROM prompt_codex WHERE id=?",(row['id'],)).fetchone()
                    if other is None:
                        raise UpdateBlocked("incoming_database_loses_reserved_prompt")
                    for field in row.keys():
                        if field in ('updated_at','status','analizzato','analyzed_at','analysis_source_sha256'):
                            continue
                        if field not in other.keys() or (row[field] is not None and row[field]!=other[field]):
                            raise UpdateBlocked("incoming_database_changes_recorded_prompt")
                    if other['updated_at']<row['updated_at'] or (row['status']=='cancelled' and other['status']!='cancelled') or (row['status']=='launched' and other['status']=='registered'):
                        raise UpdateBlocked("incoming_database_regresses_prompt")
                if live.execute("SELECT 1 FROM sqlite_master WHERE name='prompt_codex_descriptions'").fetchone():
                    if not incoming.execute("SELECT 1 FROM sqlite_master WHERE name='prompt_codex_descriptions'").fetchone():
                        raise UpdateBlocked('incoming_database_loses_description_schema')
                    for description in live.execute('SELECT * FROM prompt_codex_descriptions'):
                        other=incoming.execute('SELECT * FROM prompt_codex_descriptions WHERE prompt_id=?',(description['prompt_id'],)).fetchone()
                        if other is None or dict(other)!=dict(description):
                            raise UpdateBlocked('incoming_database_changes_recorded_description')
                if 'analizzato' in {r[1] for r in live.execute('PRAGMA table_info(prompt_codex)')}:
                    for row in rows:
                        other = incoming.execute('SELECT * FROM prompt_codex WHERE id=?',(row['id'],)).fetchone()
                        if 'analizzato' not in other.keys() or (row['analizzato'] and (not other['analizzato'] or other['analyzed_at']<row['analyzed_at'] or (other['analyzed_at']==row['analyzed_at'] and other['analysis_source_sha256']!=row['analysis_source_sha256']))):
                            raise UpdateBlocked('incoming_database_regresses_analysis')
                    if not incoming.execute("SELECT 1 FROM sqlite_master WHERE name='prompt_codex_findings'").fetchone():
                        raise UpdateBlocked('incoming_database_loses_findings_schema')
                    for finding in live.execute('SELECT * FROM prompt_codex_findings'):
                        other = incoming.execute('SELECT * FROM prompt_codex_findings WHERE finding_id=?',(finding['finding_id'],)).fetchone()
                        if not other or any(other[k]!=finding[k] for k in ('source_prompt_id','finding_key','created_at')) or other['updated_at']<finding['updated_at'] or (finding['resolution_prompt_id'] is not None and other['resolution_prompt_id']!=finding['resolution_prompt_id']):
                            raise UpdateBlocked('incoming_database_loses_recorded_finding')
                        if other['updated_at']==finding['updated_at'] and dict(other)!=dict(finding):
                            raise UpdateBlocked('incoming_database_changes_recorded_finding')
                if live.execute("SELECT 1 FROM sqlite_master WHERE name='codex_chats'").fetchone():
                    for table,keys in (
                        ('codex_chats',('chat_id',)),
                        ('prompt_codex_chats',('prompt_id','chat_id')),
                        ('codex_chat_findings',('finding_id',)),
                        ('codex_chat_analysis_history',('chat_id','source_sha256')),
                        ('codex_manual_steers',('chat_id','steer_number')),
                        ('codex_manual_steer_history',('observation_id',)),
                    ):
                        if not incoming.execute('SELECT 1 FROM sqlite_master WHERE name=?',(table,)).fetchone():
                            raise UpdateBlocked('incoming_database_loses_chat_schema')
                        for record in live.execute('SELECT * FROM '+table):
                            other=incoming.execute('SELECT * FROM '+table+' WHERE '+' AND '.join(k+'=?' for k in keys),tuple(record[k] for k in keys)).fetchone()
                            if not other: raise UpdateBlocked('incoming_database_loses_recorded_chat')
                            if table=='codex_chats':
                                if record['analizzato'] and (not other['analizzato'] or other['analyzed_at']<record['analyzed_at'] or (other['analyzed_at']==record['analyzed_at'] and other['analysis_source_sha256']!=record['analysis_source_sha256'])):
                                    raise UpdateBlocked('incoming_database_regresses_analysis')
                                if other['created_at']!=record['created_at'] or other['updated_at']<record['updated_at']:
                                    raise UpdateBlocked('incoming_database_regresses_chat')
                            elif table=='codex_chat_findings':
                                if any(record[k]!=other[k] for k in ('chat_id','finding_key','created_at')) or other['updated_at']<record['updated_at'] or (record['resolution_prompt_id'] is not None and other['resolution_prompt_id']!=record['resolution_prompt_id']) or (other['updated_at']==record['updated_at'] and dict(other)!=dict(record)):
                                    raise UpdateBlocked('incoming_database_loses_recorded_finding')
                            elif dict(record)!=dict(other):
                                raise UpdateBlocked('incoming_database_changes_recorded_chat_evidence')
                if live.execute("SELECT 1 FROM sqlite_master WHERE name='git_history'").fetchone():
                    for table,keys in (('git_history',('event_id',)),('git_version_events',('project_id','sha'))):
                        if not incoming.execute('SELECT 1 FROM sqlite_master WHERE name=?',(table,)).fetchone():
                            raise UpdateBlocked('incoming_database_loses_git_schema')
                        for event in live.execute('SELECT * FROM '+table):
                            other=incoming.execute('SELECT * FROM '+table+' WHERE '+' AND '.join(k+'=?' for k in keys),tuple(event[k] for k in keys)).fetchone()
                            if other is None or dict(other)!=dict(event):raise UpdateBlocked('incoming_database_regresses_git_event')
                    incoming_columns={r[1] for r in incoming.execute('PRAGMA table_info(projects)')}
                    if 'versione' not in incoming_columns:raise UpdateBlocked('incoming_database_loses_project_versions')
                    if 'git_version_source' not in incoming_columns:raise UpdateBlocked('incoming_database_loses_version_source')
                    for project in live.execute('SELECT project_id,versione,git_version_source FROM projects'):
                        other=incoming.execute('SELECT versione,git_version_source FROM projects WHERE project_id=?',(project['project_id'],)).fetchone()
                        if other is None or other[0]<project['versione']:raise UpdateBlocked('incoming_database_regresses_project_version')
                        if project['git_version_source']=='NV.txt' and other[1]!='NV.txt':raise UpdateBlocked('incoming_database_regresses_nv_adoption')
            finally:
                incoming.close()
    finally:
        live.close()


def remote_tracks_database(repo: Path) -> bool:
    return git(
        repo,
        "cat-file",
        "-e",
        f"origin/{CANONICAL_BRANCH}:megavault.sqlite",
        check=False,
    ).returncode == 0


def runtime_link_ready(repo: Path) -> bool:
    compatibility = repo / "megavault.sqlite"
    return (
        repo.resolve() == CANONICAL_REPO.resolve()
        and compatibility.is_symlink()
        and compatibility.resolve(strict=False) == RUNTIME_DB
        and RUNTIME_DB.is_file()
        and compatibility.samefile(RUNTIME_DB)
    )


def update(repo: Path, *, expected_repo: Path = CANONICAL_REPO,
           preserve_untracked: bool = False,
           integrated_prompt_snapshot: bool = False,
           runtime_db_cutover: bool = False) -> dict[str, str]:
    repo = repo.resolve()
    if repo != expected_repo.resolve():
        raise UpdateBlocked(f"noncanonical_checkout:{repo}")
    if git(repo, "rev-parse", "--is-inside-work-tree").stdout.strip() != "true":
        raise UpdateBlocked("not_git_worktree")
    operation = operation_in_progress(repo)
    if operation:
        raise UpdateBlocked(f"git_operation_in_progress:{operation}")
    branch = git(repo, "branch", "--show-current").stdout.strip()
    if branch != CANONICAL_BRANCH:
        raise UpdateBlocked(f"wrong_branch:{branch or 'detached'}")
    if preserve_untracked:
        verify_preserved_untracked(repo)
    dirty = git(repo, "status", "--porcelain", *(["--untracked-files=no"] if preserve_untracked else [])).stdout.strip()
    snapshot_blob = None
    runtime_transition = False
    if dirty:
        runtime_transition = runtime_db_cutover and dirty in {
            "T  megavault.sqlite",
            " T megavault.sqlite",
            "T megavault.sqlite",
            "D  megavault.sqlite",
            "D megavault.sqlite",
        } and runtime_link_ready(repo)
        if not runtime_transition and (not integrated_prompt_snapshot or dirty != "M megavault.sqlite"):
            raise UpdateBlocked("dirty_worktree")
        if not runtime_transition:
            # Historical explicit snapshot cutover only: the live DB must equal
            # the already integrated Git blob.
            git(repo,"fetch","--no-tags","origin",f"+refs/heads/{CANONICAL_BRANCH}:refs/remotes/origin/{CANONICAL_BRANCH}")
            if git(repo,"hash-object","megavault.sqlite").stdout.strip() != git(repo,"rev-parse",f"origin/{CANONICAL_BRANCH}:megavault.sqlite").stdout.strip():
                raise UpdateBlocked("live_db_not_integrated_snapshot")
            snapshot_blob = git(repo,"rev-parse",f"origin/{CANONICAL_BRANCH}:megavault.sqlite").stdout.strip()

    before = git(repo, "rev-parse", "HEAD").stdout.strip()
    git(
        repo,
        "fetch",
        "--no-tags",
        "origin",
        f"+refs/heads/{CANONICAL_BRANCH}:refs/remotes/origin/{CANONICAL_BRANCH}",
    )
    counts = git(repo, "rev-list", "--left-right", "--count", f"HEAD...origin/{CANONICAL_BRANCH}").stdout.split()
    if len(counts) != 2:
        raise UpdateBlocked("relation_check_failed")
    ahead, behind = map(int, counts)
    if ahead:
        raise UpdateBlocked(f"local_ahead_or_diverged:ahead={ahead}:behind={behind}")
    if behind:
        tracks_database = remote_tracks_database(repo)
        if tracks_database:
            guard_prompt_snapshot(repo)
        previous: list[str] | None = None
        saved_runtime_link: Path | None = None
        try:
            if snapshot_blob:
                previous = git(repo,"ls-files","-s","megavault.sqlite").stdout.split()
                git(repo,"update-index","--cacheinfo",previous[0],snapshot_blob,"megavault.sqlite")
            elif runtime_transition:
                if tracks_database:
                    raise UpdateBlocked("remote_still_tracks_runtime_database")
                previous = git(repo,"ls-files","-s","megavault.sqlite").stdout.split()
                if previous and (len(previous) != 4 or previous[3] != "megavault.sqlite"):
                    raise UpdateBlocked("runtime_database_index_entry_invalid")
                saved_runtime_link = RUNTIME_DB.parent / ".megavault-compatibility-link"
                if saved_runtime_link.exists() or saved_runtime_link.is_symlink():
                    raise UpdateBlocked("runtime_database_saved_link_exists")
                os.replace(repo / "megavault.sqlite", saved_runtime_link)
                if previous:
                    git(repo, "update-index", "--force-remove", "--", "megavault.sqlite")
            git(repo, "merge", "--ff-only", f"origin/{CANONICAL_BRANCH}")
        except (UpdateBlocked, OSError) as exc:
            if previous:
                git(repo,"update-index","--add","--cacheinfo",previous[0],previous[1],previous[3])
            if saved_runtime_link is not None and saved_runtime_link.is_symlink():
                os.replace(saved_runtime_link, repo / "megavault.sqlite")
            if isinstance(exc, UpdateBlocked):
                raise
            raise UpdateBlocked("runtime_database_transition_failed:" + str(exc)) from exc
        if saved_runtime_link is not None:
            if not saved_runtime_link.is_symlink():
                raise UpdateBlocked("runtime_database_saved_link_missing")
            os.replace(saved_runtime_link, repo / "megavault.sqlite")
    validate(repo, preserve_untracked=preserve_untracked)
    if preserve_untracked:
        verify_preserved_untracked(repo)
    if git(repo, "status", "--porcelain", *(["--untracked-files=no"] if preserve_untracked else [])).stdout.strip():
        raise UpdateBlocked("post_update_dirty")
    after = git(repo, "rev-parse", "HEAD").stdout.strip()
    remote = git(repo, "rev-parse", f"origin/{CANONICAL_BRANCH}").stdout.strip()
    if after != remote:
        raise UpdateBlocked("post_update_not_synchronized")
    return {"status": "PASS", "before": before, "after": after, "changed": str(before != after).lower()}


def check_protocol_references(repo: Path, sha: str) -> dict:
    """Reuse this updater's verified revision; never mutate consumers or open Chrome."""
    resolver = repo / "tools" / "protocol_resolver.py"
    if not resolver.is_file():
        return {"status": "not_installed"}
    consumer = Path(os.environ.get("CODEX_HOME", str(Path.home() / ".codex"))) / "AGENTS.md"
    command = [sys.executable, str(resolver), "--repo", str(repo), "--verified-sha", sha, "check"]
    command += ["--consumer", str(consumer)]
    try:
        result = subprocess.run(command, capture_output=True, text=True, timeout=30,
                                env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1"))
        report = json.loads(result.stdout)
    except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
        raise UpdateBlocked("protocol_reference_check_unavailable") from exc
    if result.returncode or report.get("status") != "PASS":
        raise UpdateBlocked("protocol_reference_check_blocked:" + report.get("reason", "unknown"))
    return report


def main() -> int:
    LOCK_PATH.parent.mkdir(parents=True, exist_ok=True)
    with LOCK_PATH.open("a+", encoding="utf-8") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        try:
            args = sys.argv[1:]
            cutover = None
            if "--cutover-runtime-db" in args:
                position = args.index("--cutover-runtime-db")
                try:
                    backup = Path(args[position + 1])
                except IndexError as exc:
                    raise UpdateBlocked("cutover_backup_path_required") from exc
                try:
                    cutover = cutover_runtime_database(backup=backup)
                except (OSError, sqlite3.Error, ValueError) as exc:
                    raise UpdateBlocked("runtime_db_cutover_failed:" + str(exc)) from exc
            result = update(
                CANONICAL_REPO,
                preserve_untracked="--preserve-untracked" in args,
                integrated_prompt_snapshot="--integrated-prompt-snapshot" in args,
                runtime_db_cutover=cutover is not None,
            )
            if cutover is not None:
                result["runtime_db"] = cutover["runtime_db"]
            result["protocol_references"] = check_protocol_references(CANONICAL_REPO, result["after"])
        except UpdateBlocked as exc:
            print(json.dumps({"status": "BLOCKED", "reason": str(exc)}, sort_keys=True))
            return 2
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
