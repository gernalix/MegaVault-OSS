#!/usr/bin/env python3
"""Explicit MegaVault composition root."""

from __future__ import annotations

import sys

from ai.megavault_core import (
    ROOT,
    DB,
    PROTOCOL,
    SCHEMA_VERSION,
    CANONICAL_TAG_RE,
    DEFAULT_CANONICAL_TAGS,
    DEFAULT_TAG_ALIASES,
    ROOT_ALLOWLIST,
    ALLOWED_TRACKED_MARKDOWN,
    TRACKED_FORBIDDEN_PREFIXES,
    TRACKED_FORBIDDEN_FILES,
    REQUIRED_PROTOCOL_FAMILIES,
    SECRET_PATTERNS,
    TagConflictError,
    TagNotFoundError,
    connect,
    PROMPT_ID_MIN,
    PROMPT_ID_SPACE,
    PROMPT_ID_STATUSES,
    ensure_prompt_id_schema,
    table_columns,
    table_exists,
    ensure_column,
    incident_id_is_integer,
    normalize_tag_name,
    normalize_canonical_tag_name,
    resolve_tag,
    create_tag,
    resolve_or_create_tag,
    ensure_default_incident_taxonomy,
    add_tag_alias,
    link_incident_tag,
    search_incidents_by_tags,
    split_legacy_tag_tokens,
    create_incident,
    execute_statements,
    create_incident_tables,
    migrate_incident_schema,
    backfill_legacy_incident_tags,
    normalize_remote_url,
    git_value,
    repository_runtime_parts,
    infer_repository_kind,
    refresh_repository_index_rows,
    normalized_sql,
    ensure_view,
    ensure_codex_project_index_view,
    ensure_codex_retrieval_views,
    ensure_project_context_schema,
    migrate_project_index_schema,
    git_tracked,
    protocol_semantic_errors,
    secret_scan_errors,
    schema_errors,
    validate,
    print_errors,
    project,
    CODEX_PROJECT_FIELDS,
    project_index_row,
    project_list_command,
    print_project_retrieval_rows,
    CODEX_WORK_QUEUE_FIELDS,
    CODEX_STATUS_LIST_FIELDS,
    project_view_command,
    project_show_command,
    CODEX_PROJECT_CONTEXT_FIELDS,
    codex_project_context_command,
    project_path_command,
    normalize_github_remote,
    repo_slug,
    next_repository_id,
    find_registered_github_repo,
    local_repository_metadata,
    local_repository_matches,
    register_local_repo_command,
    register_github_repo_command,
    migrate_database,
    print_incident_rows,
    tag_list_command,
    tag_resolve_command,
    tag_create_command,
    tag_command,
    tag_alias_command,
    incident_tag_command,
    incident_search_command,
    incident_command,
    incident_create_command,
)
from ai.git_purity import dispatch as _dispatch_git_purity
from ai.prompt_codex import dispatch as _dispatch_prompt
from ai.batches import dispatch as _dispatch_batch
from ai.megavault_core import main as _core_main
from ai.operational_indexes import dispatch as _dispatch_operational
from ai.operational_indexes import migrate_operational_indexes
from ai.workflow_events import dispatch as _dispatch_workflow_events
from ai.database_inventory import dispatch as _dispatch_database_inventory
from ai.human_ids import dispatch as _dispatch_human_ids
from ai.inventory_bootstrap import dispatch as _dispatch_inventory_bootstrap
from ai.command_catalog import dispatch as _dispatch_command_catalog
from ai.command_run import dispatch as _dispatch_command_run
from ai.credential_refs import dispatch as _dispatch_secret_refs
from ai.service_runtime import dispatch as _dispatch_service_runtime
from ai.capsule_registry import dispatch as _dispatch_capsules
from ai.capsule_registry import ensure_schema as ensure_capsule_schema
from ai.capsule_registry import aggregate_report as capsule_aggregate_report
from ai.capsule_registry import check_repository as capsule_check_repository
from ai.project_scope import dispatch as _dispatch_project_scope


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    from ai.project_nv import banner
    banner(ROOT, args)
    if args[:2] == ["git-actions", "delta"]:
        from ai.git_actions import dispatch as dispatch_actions
        return dispatch_actions(args, db_path=DB)
    scope = _dispatch_project_scope(args, db_path=DB)
    if scope is not None:
        return scope
    git_purity = _dispatch_git_purity(args, db_path=DB)
    if git_purity is not None:
        return git_purity
    from ai.kuma_incidents import dispatch as dispatch_kuma
    kuma = dispatch_kuma(args, DB)
    if kuma is not None:
        return kuma
    # MV2.2 retires Pn/Batch as task entities, not the underlying records.
    # Native chat synchronization and findings still use canonical SQLite.
    # In particular, an existing systemd service invokes "prompt archive-sync".
    if args and args[0] in ("prompt", "batch"):
        import json
        allowed = {
            "prompt": {
                "show", "verify", "chat", "pending",
                "archive-sync", "analysis-queue", "analysis-backlog",
                "analysis-export", "analysis-commit",
                "steer-refresh", "steer-show",
            },
            "batch": {"list", "queue", "show", "plan"},
        }
        if len(args) < 2 or args[1] not in allowed[args[0]]:
            print(json.dumps({"status": "RETIRED", "error":
                "Pn/Batch creation and mutation retired in MV2.2; "
                "existing history, chat archives and analysis remain available."}))
            return 2
        return (_dispatch_prompt(args, db_path=DB) if args[0] == "prompt"
                else _dispatch_batch(args, db_path=DB))
    capsules = _dispatch_capsules(args, db_path=DB)
    if capsules is not None:
        return capsules
    database_inventory = _dispatch_database_inventory(args, db_path=DB)
    if database_inventory is not None:
        return database_inventory
    human_ids = _dispatch_human_ids(args, db_path=DB)
    if human_ids is not None:
        return human_ids
    inventory_bootstrap = _dispatch_inventory_bootstrap(args, db_path=DB)
    if inventory_bootstrap is not None:
        return inventory_bootstrap
    command_catalog = _dispatch_command_catalog(args, db_path=DB)
    if command_catalog is not None:
        return command_catalog
    command_run = _dispatch_command_run(args, db_path=DB)
    if command_run is not None:
        return command_run
    secret_refs = _dispatch_secret_refs(args, db_path=DB)
    if secret_refs is not None:
        return secret_refs
    service_runtime = _dispatch_service_runtime(args, db_path=DB)
    if service_runtime is not None:
        return service_runtime
    operational = _dispatch_operational(args)
    if operational is not None:
        return operational
    workflow_events = _dispatch_workflow_events(args)
    if workflow_events is not None:
        return workflow_events
    if args and args[0] == "migrate":
        result = _core_main(args)
        if result != 0:
            return result
        return migrate_operational_indexes()
    return _core_main(args)


if __name__ == "__main__":
    raise SystemExit(main())
