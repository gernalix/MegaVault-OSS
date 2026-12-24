"""Read-only cross-project scope and local write preflight.

MegaVault keeps normalized maintenance status separate from archive state and
observed location.  None of those fields alone proves current access.
"""
from __future__ import annotations

import argparse
from contextlib import closing
import json
import re
import sqlite3
import subprocess
import sys
from pathlib import Path


class ScopeError(ValueError):
    """A requested repository scope cannot be safely authorized."""


def inactive_status(status: str | None) -> bool:
    """A maintenance flag cannot reactivate an explicitly retired project."""
    words = set(re.findall(r"[a-z]+", (status or "").lower()))
    return bool(words & {"inactive", "superseded", "obsolete", "retired", "archived"}) or {"not", "active"} <= words


def active_status(status: str | None) -> bool:
    """Only positively active or installed lifecycle states authorize bulk work."""
    words = set(re.findall(r"[a-z]+", (status or "").lower()))
    return not inactive_status(status) and 'not' not in words and bool(words & {'active', 'installed'})


def historical_registration(row: dict) -> bool:
    """A noncanonical legacy ID without a current target is registry history."""
    return (not row.get('canonical') and row.get('repository_kind') == 'legacy'
            and not row.get('worktree_path') and not (row.get('remote_url') or row.get('has_remote')))


def github_remote_name(url: str) -> str | None:
    """Extract a GitHub repository identity without exposing a raw remote URL."""
    match = re.fullmatch(
        r"(?:https://github\.com/|git@github\.com:|ssh://git@github\.com/)"
        r"([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+?)(?:\.git)?/?",
        url.strip(),
    )
    return match[1] if match else None


def _local_git_check(path: str | None, expected_remote: str | None) -> bool:
    """Verify the checkout root and, if registered, its Git origin identity."""
    if not path:
        return False
    root = Path(path).expanduser()
    if not root.is_dir():
        return False
    try:
        result = subprocess.run(
            ["git", "-C", str(root), "rev-parse", "--show-toplevel"],
            capture_output=True, text=True, timeout=5, check=False,
        )
        if not (
            result.returncode == 0
            and bool(result.stdout.strip())
            and Path(result.stdout.strip()).resolve() == root.resolve()
        ):
            return False
        if expected_remote:
            origin = subprocess.run(
                ["git", "-C", str(root), "remote", "get-url", "origin"],
                capture_output=True, text=True, timeout=5, check=False,
            )
            from ai.megavault_core import normalize_github_remote
            return (
                origin.returncode == 0
                and normalize_github_remote(origin.stdout)
                == normalize_github_remote(expected_remote)
            )
        return True
    except (OSError, subprocess.TimeoutExpired):
        return False



def _repository_topology(projects: list[dict], repo_rows: list[dict]) -> dict:
    """Report Git remote identities without deleting or hiding registry rows.

    Multiple rows may describe a historical identity, a local checkout, or a
    remote deployment of the same Git repository. A missing remote is not proof
    of a distinct repository (nor proof of equivalence).
    """
    from ai.megavault_core import normalize_github_remote

    rows_by_project: dict[int, list[dict]] = {p["project_id"]: [] for p in projects}
    for row in repo_rows:
        rows_by_project[row["project_id"]].append(row)

    details: list[dict] = []
    remote_projects: dict[str, set[int]] = {}
    counts = {
        "distinct_registered_remotes": 0,
        "projects_with_multiple_registrations": 0,
        "projects_with_multiple_registered_remotes": 0,
        "projects_with_unresolved_repository_identity": 0,
        "duplicate_remote_registration_rows": 0,
        "historical_rows_without_remote": 0,
        "remotes_shared_across_projects": 0,
    }
    for project in projects:
        rows = rows_by_project[project["project_id"]]
        remote_groups: dict[str, list[str]] = {}
        historical_ids: list[str] = []
        unresolved_ids: list[str] = []
        for row in rows:
            normalized = normalize_github_remote(row["remote_url"] or "")
            if normalized:
                remote_groups.setdefault(normalized, []).append(row["repository_id"])
            elif historical_registration(row):
                historical_ids.append(row["repository_id"])
            else:
                unresolved_ids.append(row["repository_id"])

        for remote in remote_groups:
            remote_projects.setdefault(remote, set()).add(project["project_id"])
        counts["distinct_registered_remotes"] += len(remote_groups)
        counts["duplicate_remote_registration_rows"] += sum(
            len(ids) - 1 for ids in remote_groups.values()
        )
        counts["historical_rows_without_remote"] += len(historical_ids)
        if len(rows) > 1:
            counts["projects_with_multiple_registrations"] += 1
        if len(remote_groups) > 1:
            counts["projects_with_multiple_registered_remotes"] += 1
        if unresolved_ids or not remote_groups:
            counts["projects_with_unresolved_repository_identity"] += 1
        if len(remote_groups) > 1:
            classification = "multiple_registered_remotes"
        elif unresolved_ids or not remote_groups:
            classification = "unverified"
        else:
            classification = "one_registered_remote"

        if len(rows) > 1 or classification != "one_registered_remote":
            details.append({
                "project_id": project["project_id"],
                "slug": project["slug"],
                "classification": classification,
                "registered_rows": len(rows),
                "remote_groups": [
                    {"remote": url, "repository_ids": sorted(ids)}
                    for url, ids in sorted(remote_groups.items())
                ],
                "historical_ids": sorted(historical_ids),
                "unresolved_ids": sorted(unresolved_ids),
            })
    shared_remotes = [
        {"remote": remote, "project_ids": sorted(project_ids)}
        for remote, project_ids in sorted(remote_projects.items())
        if len(project_ids) > 1
    ]
    counts["remotes_shared_across_projects"] = len(shared_remotes)
    return {"counts": counts, "exceptions": details, "shared_remotes": shared_remotes}

def build_scope(
    db_path: Path,
    *,
    operation: str = "scan",
    project_ids: tuple[int, ...] = (),
    repository_ids: tuple[str, ...] = (),
    include_archived: bool = False,
    reason: str | None = None,
) -> dict:
    """Resolve explicit IDs fail-closed; permit no unverified write targets."""
    if operation not in ("scan", "modify"):
        raise ScopeError("unknown operation")
    if project_ids and repository_ids:
        raise ScopeError("choose --project-id or --repository-id, not both")
    if include_archived and not (reason and reason.strip()):
        raise ScopeError("--include-archived requires a nonempty --reason")
    if reason and not include_archived:
        raise ScopeError("--reason requires --include-archived")
    if operation == "modify" and not (project_ids or repository_ids):
        raise ScopeError("modification requires explicit --project-id or --repository-id")

    path = Path(db_path)
    if not path.is_file():
        raise ScopeError("canonical MegaVault database unavailable")
    with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)) as conn:
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA query_only=ON")
        project_rows = [
            dict(row) for row in conn.execute(
                """SELECT project_id,slug,legacy_status,maintenance_status,project_status,archived,
                          canonical_host,canonical_worktree,runtime_host,runtime_path
                   FROM codex_project_index ORDER BY project_id"""
            )
        ]
        total = conn.execute("SELECT count(*) FROM projects").fetchone()[0]
        if total != len(project_rows):
            raise ScopeError("project index does not cover the complete projects registry")
        repo_rows = [
            dict(row) for row in conn.execute(
                """SELECT repository_id,project_id,repository_kind,canonical,
                          host_id,worktree_path,remote_url
                   FROM repositories ORDER BY project_id,repository_id"""
            )
        ]
    project_by_id = {row["project_id"]: row for row in project_rows}
    repo_by_id = {row["repository_id"]: row for row in repo_rows}
    if len(project_by_id) != total or len(repo_by_id) != len(repo_rows):
        raise ScopeError("ambiguous project or repository identities")
    for project in project_rows:
        if project["archived"] not in (0, 1):
            raise ScopeError("invalid archived flag for project " + str(project["project_id"]))
        status = project["project_status"]
        if status not in ("LOCAL", "REMOTE_ONLY", "MISSING", "ARCHIVED"):
            raise ScopeError("unknown project classification: " + str(status))
        if bool(project["archived"]) != (status == "ARCHIVED"):
            raise ScopeError("archived flag and project index disagree")
        if project["maintenance_status"] not in ("maintained", "not_maintained", "archived", "unknown"):
            raise ScopeError("invalid maintenance status for project " + str(project["project_id"]))
        if bool(project["archived"]) != (project["maintenance_status"] == "archived"):
            raise ScopeError("archive and maintenance status disagree")
    for repo in repo_rows:
        if repo["project_id"] not in project_by_id:
            raise ScopeError("orphan repository " + str(repo["repository_id"]))

    requested_project_ids = set(project_ids)
    requested_repo_ids = set(repository_ids)
    if requested_project_ids - project_by_id.keys():
        raise ScopeError("unknown project ID(s): " + str(sorted(requested_project_ids - project_by_id.keys())))
    if requested_repo_ids - repo_by_id.keys():
        raise ScopeError("unknown repository ID(s): " + str(sorted(requested_repo_ids - repo_by_id.keys())))

    if requested_repo_ids:
        requested_project_ids = {repo_by_id[repo_id]["project_id"] for repo_id in requested_repo_ids}
    elif not requested_project_ids:
        requested_project_ids = set(project_by_id)

    explicitly_selected = bool(project_ids or repository_ids)
    for project_id in sorted(requested_project_ids):
        if project_by_id[project_id]["archived"] and not include_archived and explicitly_selected:
            raise ScopeError(f"project {project_id} archived: explicit exception required")

    selected_projects = [
        p for p in project_rows
        if p["project_id"] in requested_project_ids
        and (include_archived or not p["archived"])
        and (explicitly_selected or include_archived or p["maintenance_status"] == "maintained")
        and (explicitly_selected or include_archived or active_status(p["legacy_status"]))
    ]
    selected_project_ids = {p["project_id"] for p in selected_projects}
    selected_repos = [
        r for r in repo_rows
        if r["project_id"] in selected_project_ids
        and (not repository_ids or r["repository_id"] in requested_repo_ids)
    ]
    repo_ids_by_project = {p["project_id"]: [] for p in selected_projects}
    for repo in selected_repos:
        repo_ids_by_project[repo["project_id"]].append(repo["repository_id"])

    if operation == "modify":
        if not selected_repos:
            raise ScopeError("no registered repositories to modify")
        for repo in selected_repos:
            project_id = repo["project_id"]
            if not _local_git_check(repo["worktree_path"], repo["remote_url"]):
                raise ScopeError(
                    f"repository {repo['repository_id']} (project {project_id}): "
                    "local Git worktree or its origin unverified; missing/remote targets require "
                    "independent live access verification outside this local preflight"
                )

    projects = [
        {
            "project_id": p["project_id"],
            "slug": p["slug"],
            "project_status": p["project_status"],
            "legacy_status": p["legacy_status"],
            "maintenance_status": p["maintenance_status"],
            "archived": bool(p["archived"]),
            "repository_ids": repo_ids_by_project[p["project_id"]],
        }
        for p in selected_projects
    ]
    repositories = [
        {
            "repository_id": r["repository_id"],
            "project_id": r["project_id"],
            "repository_kind": r["repository_kind"],
            "canonical": bool(r["canonical"]),
            "worktree_path": r["worktree_path"],
            "has_remote": bool(r["remote_url"]),
            "github_remote": github_remote_name(r["remote_url"] or ""),
            "local_git_verified": operation == "modify",
        }
        for r in selected_repos
    ]
    return {
        "operation": operation,
        "scope_source": "megavault.sqlite:projects.status+projects.maintenance_status+projects.archived+repositories+codex_project_index",
        "include_archived": include_archived,
        "exception_reason": reason.strip() if reason else None,
        "counts": {
            "projects_total": total,
            "projects_selected": len(projects),
            "projects_archived_total": sum(bool(p["archived"]) for p in project_rows),
            "projects_maintained_total": sum(p["maintenance_status"] == "maintained" for p in project_rows),
            "projects_not_maintained_total": sum(p["maintenance_status"] == "not_maintained" for p in project_rows),
            "projects_maintenance_unknown_total": sum(p["maintenance_status"] == "unknown" for p in project_rows),
            "repositories_selected": len(repositories),
            "local": sum(p["project_status"] == "LOCAL" for p in projects),
            "remote_only": sum(p["project_status"] == "REMOTE_ONLY" for p in projects),
            "missing": sum(p["project_status"] == "MISSING" for p in projects),
            "archived": sum(p["project_status"] == "ARCHIVED" for p in projects),
        },
        "projects": projects,
        "repositories": repositories,
        "repository_topology": _repository_topology(selected_projects, selected_repos),
    }


def dispatch(argv: list[str], *, db_path: Path) -> int | None:
    if not argv or argv[0] != "project-scope":
        return None
    parser = argparse.ArgumentParser(prog="megavault.py project-scope")
    parser.add_argument("--operation", choices=("scan", "modify"), default="scan")
    parser.add_argument("--project-id", type=int, action="append", default=[])
    parser.add_argument("--repository-id", action="append", default=[])
    parser.add_argument("--include-archived", action="store_true")
    parser.add_argument("--reason")
    args = parser.parse_args(argv[1:])
    try:
        result = build_scope(
            db_path,
            operation=args.operation,
            project_ids=tuple(args.project_id),
            repository_ids=tuple(args.repository_id),
            include_archived=args.include_archived,
            reason=args.reason,
        )
    except (ScopeError, sqlite3.DatabaseError) as exc:
        print(f"PROJECT_SCOPE=BLOCKED {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, ensure_ascii=False, sort_keys=True))
    return 0
