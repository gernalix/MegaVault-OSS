-- Frozen schema v12 for isolated migration tests only. No operational rows.

CREATE TABLE schema_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);

CREATE TABLE hosts (host_id TEXT PRIMARY KEY, name TEXT NOT NULL UNIQUE, kind TEXT NOT NULL, os TEXT, role TEXT, path_root TEXT, notes TEXT);

CREATE TABLE "projects" (
      project_id INTEGER PRIMARY KEY,
      slug TEXT NOT NULL UNIQUE,
      name TEXT NOT NULL,
      status TEXT NOT NULL,
      archived INTEGER NOT NULL DEFAULT 0 CHECK(archived IN (0,1)),
      created_source TEXT NOT NULL,
      notes TEXT
    , git_staged INTEGER CHECK(git_staged IN (0,1)), git_unstaged INTEGER CHECK(git_unstaged IN (0,1)), git_untracked INTEGER CHECK(git_untracked IN (0,1)), git_dirty INTEGER CHECK(git_dirty IN (0,1)), git_conflicts INTEGER CHECK(git_conflicts IN (0,1)), git_dirty_worktrees INTEGER CHECK(git_dirty_worktrees IN (0,1)), git_local_missing INTEGER CHECK(git_local_missing IN (0,1)), git_remote_missing INTEGER CHECK(git_remote_missing IN (0,1)), git_remote_invalid INTEGER CHECK(git_remote_invalid IN (0,1)), git_local_side_branches INTEGER CHECK(git_local_side_branches IN (0,1)), git_remote_side_branches INTEGER CHECK(git_remote_side_branches IN (0,1)), git_unmerged INTEGER CHECK(git_unmerged IN (0,1)), git_diverged INTEGER CHECK(git_diverged IN (0,1)), git_upstream_missing INTEGER CHECK(git_upstream_missing IN (0,1)), git_paths_missing INTEGER CHECK(git_paths_missing IN (0,1)), git_db_inconsistent INTEGER CHECK(git_db_inconsistent IN (0,1)), git_venv_noncompliant INTEGER CHECK(git_venv_noncompliant IN (0,1)), git_unverifiable INTEGER CHECK(git_unverifiable IN (0,1)), purificato INTEGER CHECK(purificato IN (0,1)), versione INTEGER NOT NULL DEFAULT 1 CHECK(versione>=1), git_version_source TEXT NOT NULL DEFAULT 'integrated_sha', git_checked_at TEXT, git_coverage TEXT, git_fingerprint TEXT);

CREATE TABLE "project_aliases" (
      alias TEXT PRIMARY KEY,
      project_id INTEGER NOT NULL REFERENCES projects(project_id) ON UPDATE CASCADE ON DELETE RESTRICT
    );

CREATE TABLE "repositories" (
      repository_id TEXT PRIMARY KEY,
      project_id INTEGER NOT NULL REFERENCES projects(project_id) ON UPDATE CASCADE ON DELETE RESTRICT,
      location TEXT NOT NULL,
      kind TEXT NOT NULL,
      branch TEXT,
      head TEXT,
      status TEXT,
      canonical INTEGER NOT NULL DEFAULT 1 CHECK(canonical IN (0,1))
    , repository_kind TEXT, host_id TEXT REFERENCES hosts(host_id) ON UPDATE CASCADE ON DELETE SET NULL, worktree_path TEXT, remote_url TEXT, runtime_path TEXT);

CREATE TABLE "integrations" (
      integration_id TEXT PRIMARY KEY,
      project_id INTEGER REFERENCES projects(project_id) ON UPDATE CASCADE ON DELETE SET NULL,
      type TEXT NOT NULL,
      name TEXT NOT NULL,
      endpoint_ref TEXT,
      status TEXT,
      notes TEXT
    );

CREATE TABLE "services" (
      service_id TEXT PRIMARY KEY,
      project_id INTEGER REFERENCES projects(project_id) ON UPDATE CASCADE ON DELETE SET NULL,
      host_id TEXT REFERENCES hosts(host_id) ON UPDATE CASCADE ON DELETE SET NULL,
      name TEXT NOT NULL,
      scope TEXT,
      unit TEXT,
      runtime_path TEXT,
      state TEXT,
      purpose TEXT,
      source_ref TEXT
    );

CREATE TABLE "secret_refs" (
      secret_ref_id TEXT PRIMARY KEY,
      project_id INTEGER REFERENCES projects(project_id) ON UPDATE CASCADE ON DELETE SET NULL,
      host_id TEXT REFERENCES hosts(host_id) ON UPDATE CASCADE ON DELETE SET NULL,
      name TEXT NOT NULL UNIQUE,
      classification TEXT NOT NULL,
      ref_path TEXT,
      secret_type TEXT,
      consumers TEXT,
      validation TEXT,
      last_verified TEXT,
      notes TEXT
    );

CREATE TABLE "data_assets" (
      data_asset_id TEXT PRIMARY KEY,
      project_id INTEGER REFERENCES projects(project_id) ON UPDATE CASCADE ON DELETE SET NULL,
      host_id TEXT REFERENCES hosts(host_id) ON UPDATE CASCADE ON DELETE SET NULL,
      name TEXT NOT NULL,
      asset_type TEXT NOT NULL,
      path TEXT,
      status TEXT,
      notes TEXT
    );

CREATE TABLE "events" (
      event_id TEXT PRIMARY KEY,
      event_date TEXT NOT NULL,
      discovered_at TEXT NOT NULL,
      project_id INTEGER NOT NULL REFERENCES projects(project_id) ON UPDATE CASCADE ON DELETE RESTRICT,
      project_label_original TEXT NOT NULL,
      category TEXT NOT NULL,
      importance TEXT NOT NULL,
      label_short TEXT NOT NULL,
      event_type TEXT NOT NULL,
      summary TEXT NOT NULL,
      source_path TEXT NOT NULL,
      source_kind TEXT NOT NULL,
      branch TEXT,
      commit_hash TEXT,
      artifact_path TEXT,
      apk_name TEXT,
      version_name TEXT,
      version_code TEXT,
      status TEXT NOT NULL,
      confidence REAL NOT NULL,
      notes TEXT
    );

CREATE TABLE "knowledge_notes" (
      note_id TEXT PRIMARY KEY,
      project_id INTEGER REFERENCES projects(project_id) ON UPDATE CASCADE ON DELETE SET NULL,
      topic TEXT NOT NULL,
      body TEXT NOT NULL,
      source_ref TEXT,
      status TEXT NOT NULL DEFAULT 'active'
    );

CREATE TABLE "incidents" (
              incident_id INTEGER PRIMARY KEY AUTOINCREMENT,
              legacy_incident_key TEXT UNIQUE,
              project_id INTEGER REFERENCES projects(project_id) ON UPDATE CASCADE ON DELETE SET NULL,
              title TEXT NOT NULL,
              first_seen_utc TEXT,
              last_seen_utc TEXT,
              legacy_occurrence_note TEXT,
              severity TEXT,
              status TEXT NOT NULL,
              root_cause TEXT,
              resolution_summary TEXT,
              systems TEXT,
              alerts TEXT,
              prompt_refs TEXT,
              commit_refs TEXT,
              notes TEXT,
              source_ref TEXT
            );

CREATE TABLE "incident_events" (
              incident_event_id INTEGER PRIMARY KEY AUTOINCREMENT,
              incident_id INTEGER NOT NULL REFERENCES incidents(incident_id) ON UPDATE CASCADE ON DELETE CASCADE,
              event_time_utc TEXT NOT NULL,
              severity TEXT,
              status TEXT,
              source TEXT,
              detail TEXT
            );

CREATE TABLE tags (
          tag_id INTEGER PRIMARY KEY AUTOINCREMENT,
          name TEXT NOT NULL COLLATE NOCASE UNIQUE,
          description TEXT,
          created_at_utc TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        );

CREATE TABLE tag_aliases (
          alias TEXT PRIMARY KEY COLLATE NOCASE,
          tag_id INTEGER NOT NULL REFERENCES tags(tag_id) ON UPDATE CASCADE ON DELETE CASCADE
        );

CREATE TABLE incident_tags (
          incident_id INTEGER NOT NULL REFERENCES incidents(incident_id) ON UPDATE CASCADE ON DELETE CASCADE,
          tag_id INTEGER NOT NULL REFERENCES tags(tag_id) ON UPDATE CASCADE ON DELETE RESTRICT,
          PRIMARY KEY (incident_id, tag_id)
        );

CREATE TABLE project_components (
          component_id INTEGER PRIMARY KEY AUTOINCREMENT,
          project_id INTEGER NOT NULL REFERENCES projects(project_id) ON UPDATE CASCADE ON DELETE RESTRICT,
          component TEXT NOT NULL,
          type TEXT NOT NULL,
          path TEXT NOT NULL,
          purpose TEXT NOT NULL,
          UNIQUE(project_id, component)
        );

CREATE TABLE project_operations (
          operation_id INTEGER PRIMARY KEY AUTOINCREMENT,
          project_id INTEGER NOT NULL REFERENCES projects(project_id) ON UPDATE CASCADE ON DELETE RESTRICT,
          operation TEXT NOT NULL,
          command TEXT NOT NULL,
          scope TEXT NOT NULL,
          host TEXT,
          workdir TEXT,
          risk_level TEXT NOT NULL CHECK(risk_level IN ('low', 'medium', 'high')),
          notes TEXT,
          UNIQUE(project_id, operation)
        );

CREATE TABLE operational_inventory_meta(
      inventory_key TEXT PRIMARY KEY, status TEXT NOT NULL, source_ref TEXT,
      last_synced_at TEXT, notes TEXT);

CREATE TABLE kuma_monitors(
      monitor_key TEXT PRIMARY KEY,
      integration_id TEXT NOT NULL REFERENCES integrations(integration_id),
      native_monitor_id INTEGER NOT NULL, host_id TEXT REFERENCES hosts(host_id),
      name TEXT NOT NULL, monitor_type TEXT, active INTEGER,
      seen_in_last_sync INTEGER NOT NULL DEFAULT 1, target_ref TEXT,
      purpose TEXT NOT NULL DEFAULT 'UNKNOWN', last_seen_at TEXT,
      source_ref TEXT NOT NULL, notes TEXT,
      UNIQUE(integration_id,native_monitor_id));

CREATE TABLE kuma_monitor_projects(
      monitor_key TEXT NOT NULL REFERENCES kuma_monitors(monitor_key) ON DELETE CASCADE,
      project_id INTEGER NOT NULL REFERENCES projects(project_id),
      relationship TEXT NOT NULL DEFAULT 'depends_on_project', notes TEXT,
      PRIMARY KEY(monitor_key,project_id));

CREATE TABLE telegram_project_capabilities(
      project_id INTEGER NOT NULL REFERENCES projects(project_id) ON DELETE CASCADE,
      capability_id TEXT NOT NULL, mechanism TEXT NOT NULL, status TEXT NOT NULL,
      source_ref TEXT NOT NULL, explanation TEXT NOT NULL,
      PRIMARY KEY(project_id,capability_id));

CREATE TABLE prompt_id_registry (
          prompt_id INTEGER PRIMARY KEY
            CHECK (prompt_id BETWEEN 100000 AND 999999),
          parent_prompt_id INTEGER
            REFERENCES prompt_id_registry(prompt_id)
            ON UPDATE CASCADE ON DELETE RESTRICT,
          project_id INTEGER
            REFERENCES projects(project_id)
            ON UPDATE CASCADE ON DELETE SET NULL,
          source TEXT NOT NULL,
          status TEXT NOT NULL DEFAULT 'allocated'
            CHECK (status IN ('allocated', 'materialized', 'used', 'cancelled')),
          content_sha256 TEXT
            CHECK (
              content_sha256 IS NULL OR (
                length(content_sha256)=64
                AND content_sha256 NOT GLOB '*[^0-9a-f]*'
              )
            ),
          created_at_utc TEXT NOT NULL
            DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
          materialized_at_utc TEXT,
          used_at_utc TEXT,
          cancelled_at_utc TEXT,
          CHECK (parent_prompt_id IS NULL OR parent_prompt_id <> prompt_id),
          CHECK (
            (
              status='allocated'
              AND content_sha256 IS NULL
              AND materialized_at_utc IS NULL
              AND used_at_utc IS NULL
              AND cancelled_at_utc IS NULL
            )
            OR
            (
              status='materialized'
              AND content_sha256 IS NOT NULL
              AND materialized_at_utc IS NOT NULL
              AND used_at_utc IS NULL
              AND cancelled_at_utc IS NULL
            )
            OR
            (
              status='used'
              AND content_sha256 IS NOT NULL
              AND materialized_at_utc IS NOT NULL
              AND used_at_utc IS NOT NULL
              AND cancelled_at_utc IS NULL
            )
            OR
            (
              status='cancelled'
              AND used_at_utc IS NULL
              AND cancelled_at_utc IS NOT NULL
              AND (
                (
                  content_sha256 IS NULL
                  AND materialized_at_utc IS NULL
                )
                OR
                (
                  content_sha256 IS NOT NULL
                  AND materialized_at_utc IS NOT NULL
                )
              )
            )
          )
        );

CREATE TABLE prompt_id_events (
          event_id INTEGER PRIMARY KEY AUTOINCREMENT,
          prompt_id INTEGER NOT NULL
            REFERENCES prompt_id_registry(prompt_id)
            ON UPDATE CASCADE ON DELETE RESTRICT,
          event_type TEXT NOT NULL
            CHECK (event_type IN ('allocated', 'materialized', 'used', 'cancelled')),
          event_at_utc TEXT NOT NULL
            DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
          detail TEXT
        );

CREATE TABLE prompt_id_allocation_requests (
          request_id TEXT PRIMARY KEY
            CHECK (
              length(request_id) BETWEEN 1 AND 180
              AND request_id NOT GLOB '*[^A-Za-z0-9._-]*'
            ),
          prompt_id INTEGER NOT NULL UNIQUE
            REFERENCES prompt_id_registry(prompt_id)
            ON UPDATE CASCADE ON DELETE RESTRICT,
          source TEXT NOT NULL,
          project_id INTEGER,
          parent_prompt_id INTEGER,
          created_at_utc TEXT NOT NULL
            DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
        );

CREATE TABLE monitoring_targets(
      target_key TEXT PRIMARY KEY,
      project_id INTEGER REFERENCES projects(project_id) ON DELETE SET NULL,
      repository_slug TEXT NOT NULL,
      host_id TEXT REFERENCES hosts(host_id) ON DELETE SET NULL,
      runtime_identity TEXT NOT NULL,
      signal_kind TEXT NOT NULL CHECK(signal_kind IN (
        'systemd_daemon','systemd_job_freshness','http','push','event_job','manual','none')),
      producer TEXT NOT NULL,
      expected_interval_seconds INTEGER CHECK(
        expected_interval_seconds IS NULL OR expected_interval_seconds > 0),
      desired_state TEXT NOT NULL CHECK(desired_state IN ('MONITORED','EXCLUDED','PENDING')),
      kuma_monitor_key TEXT REFERENCES kuma_monitors(monitor_key) ON DELETE SET NULL,
      rationale TEXT NOT NULL,
      source_ref TEXT NOT NULL,
      last_verified_at TEXT,
      notes TEXT,
      UNIQUE(repository_slug,runtime_identity,signal_kind));

CREATE TABLE database_inventory (
          inventory_id TEXT PRIMARY KEY,
          project_id INTEGER REFERENCES projects(project_id) ON UPDATE CASCADE ON DELETE SET NULL,
          project_slug TEXT,
          repository_id TEXT REFERENCES repositories(repository_id) ON UPDATE CASCADE ON DELETE SET NULL,
          repo_identity TEXT,
          repo_path TEXT,
          repo_origin TEXT,
          git_common_dir TEXT,
          host_id TEXT REFERENCES hosts(host_id) ON UPDATE CASCADE ON DELETE SET NULL,
          db_name TEXT NOT NULL,
          source_path TEXT NOT NULL,
          classification TEXT NOT NULL CHECK(classification IN ('canonical','derived','cache','browser','test','fixture','backup','historical','demo')),
          status TEXT NOT NULL,
          last_seen TEXT,
          canonical INTEGER NOT NULL DEFAULT 0 CHECK(canonical IN (0,1)),
          datasette_expose INTEGER NOT NULL DEFAULT 0 CHECK(datasette_expose IN (0,1)),
          sync_to_oracle INTEGER NOT NULL DEFAULT 0 CHECK(sync_to_oracle IN (0,1)),
          declared INTEGER NOT NULL DEFAULT 0 CHECK(declared IN (0,1)),
          legacy_source TEXT,
          notes TEXT,
          UNIQUE(host_id, source_path)
        );

CREATE TABLE periodic_service_evidence(
      service_id TEXT PRIMARY KEY REFERENCES services(service_id) ON DELETE CASCADE,
      timer_unit TEXT NOT NULL, service_unit TEXT NOT NULL,
      enabled_semantics TEXT NOT NULL, active_semantics TEXT NOT NULL,
      defining_path TEXT NOT NULL, source_line_start INTEGER, source_line_end INTEGER,
      source_sha256 TEXT, source_kind TEXT NOT NULL,
      present INTEGER NOT NULL CHECK(present IN (0,1)),
      monitoring_decision TEXT NOT NULL CHECK(monitoring_decision IN ('MONITORED','EXCLUDED','PENDING')),
      monitoring_status TEXT NOT NULL, monitoring_rationale TEXT NOT NULL,
      monitoring_target_key TEXT REFERENCES monitoring_targets(target_key) ON DELETE SET NULL,
      reconciled_at TEXT NOT NULL, source_repository_id TEXT, source_relative_path TEXT,
      UNIQUE(timer_unit, service_id));

CREATE TABLE periodic_service_reconciliations(
      host_id TEXT NOT NULL REFERENCES hosts(host_id), scope TEXT NOT NULL,
      evidence_hash TEXT NOT NULL, reconciled_at TEXT NOT NULL, timer_count INTEGER NOT NULL,
      PRIMARY KEY(host_id,scope));

CREATE TABLE capsule_repository_policy (
          repository_id TEXT PRIMARY KEY
            REFERENCES repositories(repository_id) ON UPDATE CASCADE ON DELETE CASCADE,
          coverage_state TEXT NOT NULL CHECK(coverage_state IN ('eligible','excluded')),
          exclusion_reason TEXT CHECK(exclusion_reason IN (
            'obsolete','generated','vendor','mirror','throwaway','fully_absorbed'
          )),
          source TEXT NOT NULL,
          updated_at_utc TEXT NOT NULL,
          CHECK(
            (coverage_state='eligible' AND exclusion_reason IS NULL) OR
            (coverage_state='excluded' AND exclusion_reason IS NOT NULL)
          )
        );

CREATE TABLE capsule_registry (
          repository_id TEXT PRIMARY KEY
            REFERENCES repositories(repository_id) ON UPDATE CASCADE ON DELETE CASCADE,
          manifest_path TEXT,
          standard_ref TEXT,
          source_ref TEXT,
          source_sha256 TEXT,
          source_timestamp_utc TEXT,
          repository_head TEXT,
          discovery_state TEXT NOT NULL CHECK(discovery_state IN (
            'not_scanned','absent','present','invalid','unavailable'
          )),
          verification_state TEXT NOT NULL CHECK(verification_state IN (
            'pass','fail','unverified','not_applicable','not_evaluated'
          )),
          checked_mode TEXT CHECK(checked_mode IN ('FAST','FULL')),
          checked_at_utc TEXT
        );

CREATE TABLE capsule_artifact_status (
          repository_id TEXT NOT NULL
            REFERENCES repositories(repository_id) ON UPDATE CASCADE ON DELETE CASCADE,
          artifact_key TEXT NOT NULL,
          artifact_path TEXT,
          presence_state TEXT NOT NULL CHECK(presence_state IN (
            'present','absent','unavailable'
          )),
          verification_state TEXT NOT NULL CHECK(verification_state IN (
            'pass','fail','unverified','not_applicable','not_evaluated'
          )),
          source_sha256 TEXT,
          source_timestamp_utc TEXT,
          checked_at_utc TEXT NOT NULL,
          PRIMARY KEY(repository_id, artifact_key)
        );

CREATE TABLE capsule_criterion_status (
          repository_id TEXT NOT NULL
            REFERENCES repositories(repository_id) ON UPDATE CASCADE ON DELETE CASCADE,
          criterion_id TEXT NOT NULL,
          state TEXT NOT NULL CHECK(state IN (
            'pass','fail','unverified','not_applicable','not_evaluated'
          )),
          mode TEXT NOT NULL CHECK(mode IN ('FAST','FULL')),
          evidence_json TEXT NOT NULL CHECK(json_valid(evidence_json)),
          checked_at_utc TEXT NOT NULL,
          PRIMARY KEY(repository_id, criterion_id)
        );

CREATE TABLE prompt_codex (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 request_key TEXT NOT NULL UNIQUE CHECK(length(request_key) BETWEEN 1 AND 180),
 project_id INTEGER NOT NULL REFERENCES projects(project_id),
 title TEXT NOT NULL CHECK(length(trim(title))>0),
 prompt_body TEXT NOT NULL CHECK(length(trim(prompt_body))>0),
 registration_sha256 TEXT NOT NULL CHECK(length(registration_sha256)=64),
 prompt_sha256 TEXT NOT NULL CHECK(length(prompt_sha256)=64 AND prompt_sha256 NOT GLOB '*[^0-9a-f]*'),
 is_goal INTEGER NOT NULL CHECK(is_goal IN (0,1)),
 model TEXT NOT NULL CHECK(length(trim(model))>0),
 reasoning TEXT NOT NULL CHECK(reasoning IN ('none','minimal','low','medium','high','xhigh','max','ultra')),
 megavault_mode TEXT NOT NULL CHECK(megavault_mode IN ('FAST','STANDARD','STRICT')),
 chatgpt_source_url TEXT, codex_deeplink TEXT,
 status TEXT NOT NULL DEFAULT 'registered' CHECK(status IN ('registered','launched','cancelled')),
 parent_prompt_id INTEGER REFERENCES prompt_codex(id), github_issue_ref TEXT,
 reserved_at TEXT NOT NULL, launched_at TEXT, updated_at TEXT NOT NULL, analizzato INTEGER NOT NULL DEFAULT 0 CHECK(analizzato IN (0,1)), analyzed_at TEXT, analysis_source_sha256 TEXT CHECK(analysis_source_sha256 IS NULL OR (length(analysis_source_sha256)=64 AND analysis_source_sha256 NOT GLOB '*[^0-9a-f]*')), origin TEXT NOT NULL DEFAULT 'chatgpt_web' CHECK(origin IN ('chatgpt_web','codex')), prompt_kind TEXT NOT NULL DEFAULT 'initial' CHECK(prompt_kind IN ('initial','steer','followup')),
 CHECK(parent_prompt_id IS NULL OR parent_prompt_id<>id),
 CHECK((status='launched' AND launched_at IS NOT NULL) OR status<>'launched')
);

CREATE TABLE prompt_codex_pending_fields (
 prompt_id INTEGER NOT NULL REFERENCES prompt_codex(id),
 field_name TEXT NOT NULL CHECK(field_name IN ('chatgpt_source_url','codex_deeplink','parent_prompt_id','github_issue_ref')),
 responsible TEXT NOT NULL CHECK(responsible IN ('user','assistant','integration')),
 state TEXT NOT NULL CHECK(state IN ('pending','resolved','not_applicable')),
 created_at TEXT NOT NULL, resolved_at TEXT, last_reminded_at TEXT, resolution_reason TEXT,
 PRIMARY KEY(prompt_id,field_name),
 CHECK((state='pending' AND resolved_at IS NULL) OR (state<>'pending' AND resolved_at IS NOT NULL))
);

CREATE TABLE prompt_codex_findings (
 finding_id INTEGER PRIMARY KEY AUTOINCREMENT,
 source_prompt_id INTEGER NOT NULL REFERENCES prompt_codex(id),
 finding_key TEXT NOT NULL CHECK(length(trim(finding_key)) BETWEEN 1 AND 180),
 category TEXT NOT NULL CHECK(category IN ('bottleneck','bug_warning','automation','improvement')),
 severity TEXT NOT NULL CHECK(severity IN ('info','low','medium','high','critical')),
 description TEXT NOT NULL CHECK(length(trim(description))>0),
 recommended_action TEXT NOT NULL CHECK(length(trim(recommended_action))>0),
 evidence_ref TEXT NOT NULL,
 source_sha256 TEXT NOT NULL CHECK(length(source_sha256)=64),
 resolution_prompt_id INTEGER REFERENCES prompt_codex(id),
 disposition TEXT NOT NULL DEFAULT 'open' CHECK(disposition IN ('open','acknowledged','resolved','dismissed','superseded')),
 created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
 UNIQUE(source_prompt_id,finding_key),
 CHECK(resolution_prompt_id IS NULL OR resolution_prompt_id<>source_prompt_id)
);

CREATE TABLE codex_chats (
 chat_id TEXT PRIMARY KEY CHECK(length(chat_id)=36 AND chat_id=lower(chat_id) AND substr(chat_id,9,1)='-' AND substr(chat_id,14,1)='-' AND substr(chat_id,19,1)='-' AND substr(chat_id,24,1)='-' AND length(replace(chat_id,'-',''))=32 AND replace(chat_id,'-','') NOT GLOB '*[^0-9a-f]*'),
 analizzato INTEGER NOT NULL DEFAULT 0 CHECK(analizzato IN (0,1)),
 analyzed_at TEXT, analysis_source_sha256 TEXT,
 created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
 CHECK((analizzato=0 AND analyzed_at IS NULL AND analysis_source_sha256 IS NULL) OR
 (analizzato=1 AND analyzed_at IS NOT NULL AND length(analysis_source_sha256)=64))
);

CREATE TABLE prompt_codex_chats (
 prompt_id INTEGER NOT NULL REFERENCES prompt_codex(id),
 chat_id TEXT NOT NULL REFERENCES codex_chats(chat_id),
 bound_at TEXT NOT NULL,
 PRIMARY KEY(prompt_id,chat_id)
);

CREATE TABLE codex_chat_analysis_history (
 chat_id TEXT NOT NULL REFERENCES codex_chats(chat_id),
 source_sha256 TEXT NOT NULL, analyzed_at TEXT NOT NULL, findings_json TEXT NOT NULL,
 PRIMARY KEY(chat_id,source_sha256)
);

CREATE TABLE codex_chat_findings (
 finding_id INTEGER PRIMARY KEY AUTOINCREMENT,
 chat_id TEXT NOT NULL REFERENCES codex_chats(chat_id),
 finding_key TEXT NOT NULL CHECK(length(trim(finding_key)) BETWEEN 1 AND 180),
 category TEXT NOT NULL CHECK(category IN ('bottleneck','bug_warning','automation','improvement')),
 severity TEXT NOT NULL CHECK(severity IN ('info','low','medium','high','critical')),
 description TEXT NOT NULL CHECK(length(trim(description))>0),
 recommended_action TEXT NOT NULL CHECK(length(trim(recommended_action))>0),
 evidence_ref TEXT NOT NULL,
 source_sha256 TEXT NOT NULL CHECK(length(source_sha256)=64),
 resolution_prompt_id INTEGER REFERENCES prompt_codex(id),
 disposition TEXT NOT NULL DEFAULT 'open' CHECK(disposition IN ('open','acknowledged','resolved','dismissed','superseded')),
 retained_disposition TEXT CHECK(retained_disposition IS NULL OR retained_disposition IN ('open','acknowledged','resolved','dismissed')),
 created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
 UNIQUE(chat_id,finding_key)
);

CREATE TABLE git_observations (
 repository_id TEXT NOT NULL REFERENCES repositories(repository_id),
 kind TEXT NOT NULL CHECK(kind IN ('repository','worktree','branch','cloud','historical')),
 observation_key TEXT NOT NULL, project_id INTEGER NOT NULL REFERENCES projects(project_id),
 host_id TEXT REFERENCES hosts(host_id), checked_at TEXT NOT NULL,
 source TEXT NOT NULL, verified INTEGER NOT NULL CHECK(verified IN (0,1)),
 sha TEXT, evidence_json TEXT NOT NULL, fingerprint TEXT NOT NULL,
 PRIMARY KEY(repository_id,kind,observation_key)
);

CREATE TABLE git_exemptions (
 project_id INTEGER NOT NULL REFERENCES projects(project_id),
 repository_id TEXT NOT NULL REFERENCES repositories(repository_id),
 check_name TEXT NOT NULL, observation_key TEXT NOT NULL DEFAULT '*',
 reason TEXT NOT NULL CHECK(length(trim(reason))>0), expires_at TEXT NOT NULL,
 PRIMARY KEY(project_id,repository_id,check_name,observation_key)
);

CREATE TABLE git_version_events (
 project_id INTEGER NOT NULL REFERENCES projects(project_id), sha TEXT NOT NULL,
 version INTEGER NOT NULL, source TEXT NOT NULL, observed_at TEXT NOT NULL,
 PRIMARY KEY(project_id,sha)
);

CREATE TABLE git_history (
 event_id TEXT PRIMARY KEY, timestamp_utc TEXT NOT NULL,
 project_id INTEGER REFERENCES projects(project_id),
 repository_id TEXT REFERENCES repositories(repository_id), host_id TEXT REFERENCES hosts(host_id),
 worktree TEXT, actor TEXT NOT NULL, session TEXT, prompt_id INTEGER REFERENCES prompt_codex(id),
 command_json TEXT NOT NULL, duration REAL, exit_code INTEGER,
 initial_head TEXT, final_head TEXT, initial_branch TEXT, final_branch TEXT,
 correlated_sha TEXT, pr_url TEXT, run_url TEXT, origin TEXT NOT NULL,
 coverage TEXT NOT NULL
);

CREATE TABLE prompt_codex_descriptions (
 prompt_id INTEGER PRIMARY KEY REFERENCES prompt_codex(id),
 human_description TEXT NOT NULL CHECK(length(trim(human_description)) BETWEEN 20 AND 1200),
 prompt_sha256 TEXT NOT NULL CHECK(length(prompt_sha256)=64),
 description_sha256 TEXT NOT NULL CHECK(length(description_sha256)=64),
 source TEXT NOT NULL CHECK(source IN ('chatgpt_web','codex')),
 created_at TEXT NOT NULL
);

CREATE INDEX idx_events_project ON events(project_id);

CREATE INDEX idx_events_date ON events(event_date);

CREATE INDEX idx_services_project ON services(project_id);

CREATE INDEX idx_incidents_project ON incidents(project_id);

CREATE INDEX idx_incidents_status ON incidents(status);

CREATE INDEX idx_incidents_seen ON incidents(last_seen_utc, first_seen_utc);

CREATE INDEX idx_incident_events_incident ON incident_events(incident_id);

CREATE INDEX idx_tag_aliases_tag ON tag_aliases(tag_id);

CREATE INDEX idx_incident_tags_tag_incident ON incident_tags(tag_id, incident_id);

CREATE INDEX idx_repositories_project_kind
          ON repositories(project_id, repository_kind, canonical, repository_id);

CREATE UNIQUE INDEX idx_repositories_one_canonical_worktree
          ON repositories(project_id)
          WHERE repository_kind='local_worktree' AND canonical=1;

CREATE INDEX idx_project_components_project
          ON project_components(project_id, type, component);

CREATE INDEX idx_project_operations_project
          ON project_operations(project_id, risk_level, operation);

CREATE INDEX idx_prompt_id_parent
          ON prompt_id_registry(parent_prompt_id);

CREATE INDEX idx_prompt_id_project_created
          ON prompt_id_registry(project_id, created_at_utc);

CREATE INDEX idx_prompt_id_status
          ON prompt_id_registry(status, created_at_utc);

CREATE INDEX idx_prompt_id_events_prompt
          ON prompt_id_events(prompt_id, event_id);

CREATE INDEX idx_database_inventory_project
          ON database_inventory(project_id, classification, status);

CREATE INDEX idx_database_inventory_repo
          ON database_inventory(repo_identity, source_path);

CREATE INDEX idx_capsule_policy_state
          ON capsule_repository_policy(coverage_state, exclusion_reason, repository_id);

CREATE INDEX idx_capsule_criteria_state
          ON capsule_criterion_status(state, criterion_id, repository_id);

CREATE INDEX prompt_codex_project ON prompt_codex(project_id,id);

CREATE INDEX prompt_codex_pending ON prompt_codex_pending_fields(state,responsible,last_reminded_at,prompt_id);

CREATE INDEX prompt_codex_updated ON prompt_codex(updated_at,id);

CREATE INDEX prompt_codex_analysis_queue ON prompt_codex(analizzato,status,id);

CREATE INDEX prompt_codex_findings_source ON prompt_codex_findings(source_prompt_id,disposition);

CREATE INDEX prompt_codex_findings_resolution ON prompt_codex_findings(resolution_prompt_id);

CREATE INDEX prompt_codex_findings_state ON prompt_codex_findings(disposition,finding_id);

CREATE INDEX prompt_codex_chats_chat ON prompt_codex_chats(chat_id,prompt_id);

CREATE INDEX codex_chat_findings_chat ON codex_chat_findings(chat_id,disposition);

CREATE INDEX git_observations_project ON git_observations(project_id,checked_at);

CREATE INDEX git_history_project ON git_history(project_id,timestamp_utc);

CREATE VIEW quota_overview AS
SELECT
    acquired_at_utc,
    weekly_used_percent,
    weekly_remaining_percent,
    weekly_reset_at_utc,
    usage_limit_resets_available,
    acquisition_status
FROM quota_snapshots
ORDER BY acquired_at_utc DESC;

CREATE VIEW quota_diagnostics AS
SELECT
    snapshot_id,
    run_id,
    acquired_at_utc,
    source_method,
    source_version,
    source_format,
    acquisition_status,
    sanitized_error,
    parse_warnings,
    provenance
FROM quota_snapshots
ORDER BY acquired_at_utc DESC;

CREATE VIEW codex_project_index AS
        WITH
        worktree AS (
          SELECT *
          FROM (
            SELECT
              r.project_id,
              r.repository_kind,
              h.name AS host_name,
              r.worktree_path,
              r.remote_url,
              r.branch,
              r.head,
              r.status,
              row_number() OVER (
                PARTITION BY r.project_id
                ORDER BY r.canonical DESC, r.repository_id
              ) AS rn
            FROM repositories r
            LEFT JOIN hosts h ON h.host_id=r.host_id
            WHERE r.repository_kind='local_worktree'
              AND r.worktree_path IS NOT NULL
          )
          WHERE rn=1
        ),
        remote_repo AS (
          SELECT *
          FROM (
            SELECT
              r.project_id,
              r.repository_kind,
              r.remote_url,
              r.branch,
              r.head,
              r.status,
              row_number() OVER (
                PARTITION BY r.project_id
                ORDER BY r.canonical DESC, r.repository_id
              ) AS rn
            FROM repositories r
            WHERE r.remote_url IS NOT NULL
          )
          WHERE rn=1
        ),
        runtime_repo AS (
          SELECT *
          FROM (
            SELECT
              r.project_id,
              r.repository_kind,
              h.name AS host_name,
              r.runtime_path,
              r.branch,
              r.status,
              row_number() OVER (
                PARTITION BY r.project_id
                ORDER BY r.canonical DESC, r.repository_id
              ) AS rn
            FROM repositories r
            LEFT JOIN hosts h ON h.host_id=r.host_id
            WHERE r.repository_kind IN ('runtime', 'remote_host')
          )
          WHERE rn=1
        ),
        runtime_service AS (
          SELECT *
          FROM (
            SELECT
              s.project_id,
              h.name AS host_name,
              s.runtime_path,
              row_number() OVER (
                PARTITION BY s.project_id
                ORDER BY
                  CASE WHEN s.state LIKE '%removed%' OR s.state LIKE '%not-found%' THEN 1 ELSE 0 END,
                  CASE WHEN h.kind='remote_server' THEN 0 ELSE 1 END,
                  s.service_id
              ) AS rn
            FROM services s
            LEFT JOIN hosts h ON h.host_id=s.host_id
            WHERE s.project_id IS NOT NULL
              AND s.runtime_path IS NOT NULL
          )
          WHERE rn=1
        ),
        legacy_project AS (
          SELECT DISTINCT project_id
          FROM repositories
          WHERE repository_kind='legacy'
        )
        SELECT
          p.project_id,
          p.slug,
          CASE
            WHEN p.archived=1 THEN 'ARCHIVED'
            WHEN worktree.worktree_path IS NOT NULL THEN 'LOCAL'
            WHEN runtime_service.runtime_path IS NOT NULL
              OR runtime_repo.host_name IS NOT NULL
              OR runtime_repo.runtime_path IS NOT NULL
              OR remote_repo.remote_url IS NOT NULL
              THEN 'REMOTE_ONLY'
            WHEN legacy_project.project_id IS NOT NULL THEN 'MISSING'
            ELSE 'MISSING'
          END AS project_status,
          p.archived,
          COALESCE(worktree.host_name, runtime_service.host_name, runtime_repo.host_name) AS canonical_host,
          worktree.worktree_path AS canonical_worktree,
          COALESCE(worktree.repository_kind, remote_repo.repository_kind, runtime_repo.repository_kind, 'legacy') AS repository_kind,
          COALESCE(worktree.branch, remote_repo.branch, runtime_repo.branch) AS canonical_branch,
          COALESCE(remote_repo.remote_url, worktree.remote_url) AS remote_url,
          COALESCE(worktree.head, remote_repo.head) AS head,
          COALESCE(worktree.status, remote_repo.status, runtime_repo.status) AS repository_status,
          COALESCE(runtime_service.host_name, runtime_repo.host_name) AS runtime_host,
          COALESCE(runtime_service.runtime_path, runtime_repo.runtime_path) AS runtime_path
        FROM projects p
        LEFT JOIN worktree ON worktree.project_id=p.project_id
        LEFT JOIN remote_repo ON remote_repo.project_id=p.project_id
        LEFT JOIN runtime_repo ON runtime_repo.project_id=p.project_id
        LEFT JOIN runtime_service ON runtime_service.project_id=p.project_id
        LEFT JOIN legacy_project ON legacy_project.project_id=p.project_id
/* codex_project_index(project_id,slug,project_status,archived,canonical_host,canonical_worktree,repository_kind,canonical_branch,remote_url,head,repository_status,runtime_host,runtime_path) */;

CREATE VIEW codex_work_queue AS
        SELECT

          project_id,
          slug,
          project_status,
          canonical_host,
          canonical_worktree,
          runtime_host,
          runtime_path,
          canonical_branch,
          remote_url

        FROM codex_project_index
        WHERE project_status IN ('LOCAL', 'REMOTE_ONLY')
        ORDER BY project_id
/* codex_work_queue(project_id,slug,project_status,canonical_host,canonical_worktree,runtime_host,runtime_path,canonical_branch,remote_url) */;

CREATE VIEW codex_remote_projects AS
        SELECT

          project_id,
          slug,
          project_status,
          canonical_host,
          canonical_worktree,
          runtime_host,
          runtime_path,
          canonical_branch,
          remote_url

        FROM codex_project_index
        WHERE project_status='REMOTE_ONLY'
        ORDER BY project_id
/* codex_remote_projects(project_id,slug,project_status,canonical_host,canonical_worktree,runtime_host,runtime_path,canonical_branch,remote_url) */;

CREATE VIEW codex_missing_projects AS
        SELECT
          project_id,
          slug,
          project_status
        FROM codex_project_index
        WHERE project_status='MISSING'
        ORDER BY project_id
/* codex_missing_projects(project_id,slug,project_status) */;

CREATE VIEW codex_archived_projects AS
        SELECT
          project_id,
          slug,
          project_status
        FROM codex_project_index
        WHERE project_status='ARCHIVED'
        ORDER BY project_id
/* codex_archived_projects(project_id,slug,project_status) */;

CREATE VIEW codex_project_context AS
        SELECT
          i.project_id,
          i.slug,
          i.project_status,
          i.canonical_host,
          i.canonical_worktree,
          i.runtime_host,
          i.runtime_path,
          i.canonical_branch,
          i.remote_url,
          coalesce((
            SELECT group_concat(component_line, '|')
            FROM (
              SELECT component || ':' || type || ':' || path || ':' || purpose AS component_line
              FROM project_components pc
              WHERE pc.project_id=i.project_id
              ORDER BY component
            )
          ), '') AS components,
          coalesce((
            SELECT group_concat(operation_line, '|')
            FROM (
              SELECT operation || ':' || risk_level || ':' || coalesce(host, '') || ':' ||
                     coalesce(workdir, '') || ':' || command || ':' || scope ||
                     CASE WHEN notes IS NULL OR notes='' THEN '' ELSE ':' || notes END AS operation_line
              FROM project_operations po
              WHERE po.project_id=i.project_id
              ORDER BY operation
            )
          ), '') AS operations
        FROM codex_project_index i
/* codex_project_context(project_id,slug,project_status,canonical_host,canonical_worktree,runtime_host,runtime_path,canonical_branch,remote_url,components,operations) */;

CREATE VIEW capsule_inventory AS
        SELECT
          p.project_id,
          p.slug AS project_slug,
          r.repository_id,
          r.repository_kind,
          r.canonical,
          r.worktree_path,
          r.remote_url,
          r.runtime_path,
          CASE
            WHEN policy.repository_id IS NOT NULL THEN policy.coverage_state
            WHEN p.archived=1 OR r.repository_kind='legacy' THEN 'excluded'
            WHEN r.canonical=0 THEN 'excluded'
            ELSE 'eligible'
          END AS coverage_state,
          CASE
            WHEN policy.repository_id IS NOT NULL THEN policy.exclusion_reason
            WHEN p.archived=1 THEN 'obsolete'
            WHEN r.canonical=0 AND EXISTS (
              SELECT 1 FROM repositories sibling
              WHERE sibling.project_id=r.project_id
                AND sibling.repository_id<>r.repository_id
                AND sibling.canonical=1
            ) THEN 'fully_absorbed'
            WHEN r.repository_kind='legacy' THEN 'obsolete'
            WHEN r.canonical=0 THEN 'mirror'
            ELSE NULL
          END AS exclusion_reason,
          CASE
            WHEN policy.repository_id IS NOT NULL THEN policy.source
            ELSE 'derived_from_canonical_registry'
          END AS policy_source,
          registry.discovery_state,
          registry.verification_state,
          registry.checked_mode,
          registry.checked_at_utc
        FROM repositories r
        JOIN projects p ON p.project_id=r.project_id
        LEFT JOIN capsule_repository_policy policy
          ON policy.repository_id=r.repository_id
        LEFT JOIN capsule_registry registry
          ON registry.repository_id=r.repository_id
/* capsule_inventory(project_id,project_slug,repository_id,repository_kind,canonical,worktree_path,remote_url,runtime_path,coverage_state,exclusion_reason,policy_source,discovery_state,verification_state,checked_mode,checked_at_utc) */;

CREATE VIEW database_inventory_read AS
        SELECT
          i.inventory_id,
          i.project_id,
          p.slug AS project_slug,
          p.name AS project_name,
          i.repository_id,
          r.location AS repository_location,
          r.kind AS repository_kind,
          r.branch AS repository_branch,
          r.head AS repository_head,
          r.status AS repository_status,
          r.canonical AS repository_canonical,
          r.worktree_path AS repository_worktree_path,
          r.remote_url AS repository_remote_url,
          r.runtime_path AS repository_runtime_path,
          i.host_id,
          h.name AS host_name,
          h.kind AS host_kind,
          h.os AS host_os,
          i.db_name,
          i.source_path,
          i.classification,
          i.status,
          i.last_seen,
          i.canonical,
          i.datasette_expose,
          i.sync_to_oracle,
          i.declared,
          i.repo_identity,
          i.repo_path,
          i.repo_origin,
          i.git_common_dir,
          i.legacy_source,
          i.notes
        FROM database_inventory AS i
        LEFT JOIN projects AS p ON p.project_id=i.project_id
        LEFT JOIN repositories AS r ON r.repository_id=i.repository_id
        LEFT JOIN hosts AS h ON h.host_id=i.host_id
/* database_inventory_read(inventory_id,project_id,project_slug,project_name,repository_id,repository_location,repository_kind,repository_branch,repository_head,repository_status,repository_canonical,repository_worktree_path,repository_remote_url,repository_runtime_path,host_id,host_name,host_kind,host_os,db_name,source_path,classification,status,last_seen,canonical,datasette_expose,sync_to_oracle,declared,repo_identity,repo_path,repo_origin,git_common_dir,legacy_source,notes) */;

CREATE VIEW kuma_monitor_index AS
    SELECT km.monitor_key,km.integration_id,i.name AS kuma_instance,km.native_monitor_id,
      km.name AS monitor_name,km.monitor_type,km.active,km.seen_in_last_sync,
      CASE WHEN km.seen_in_last_sync=0 THEN 'REMOVED_OR_NOT_SEEN'
           WHEN km.active=1 THEN 'ACTIVE' WHEN km.active=0 THEN 'INACTIVE' ELSE 'UNKNOWN' END AS monitor_state,
      km.target_ref,km.purpose AS explanation,
      CASE WHEN trim(coalesce(km.purpose,''))='' OR upper(trim(km.purpose))='UNKNOWN' THEN 'MISSING' ELSE 'DOCUMENTED' END AS explanation_status,
      km.host_id,h.name AS host_name,count(DISTINCT kmp.project_id) AS project_count,
      group_concat(DISTINCT kmp.project_id) AS project_ids,group_concat(DISTINCT p.slug) AS project_slugs,
      CASE WHEN count(DISTINCT kmp.project_id)=0 THEN 'UNMAPPED' ELSE 'MAPPED' END AS project_mapping,
      km.last_seen_at,km.source_ref,km.notes
    FROM kuma_monitors km
    LEFT JOIN integrations i ON i.integration_id=km.integration_id
    LEFT JOIN hosts h ON h.host_id=km.host_id
    LEFT JOIN kuma_monitor_projects kmp ON kmp.monitor_key=km.monitor_key
    LEFT JOIN projects p ON p.project_id=kmp.project_id
    GROUP BY km.monitor_key
/* kuma_monitor_index(monitor_key,integration_id,kuma_instance,native_monitor_id,monitor_name,monitor_type,active,seen_in_last_sync,monitor_state,target_ref,explanation,explanation_status,host_id,host_name,project_count,project_ids,project_slugs,project_mapping,last_seen_at,source_ref,notes) */;

CREATE VIEW monitoring_target_index AS
    SELECT mt.target_key,mt.project_id,p.slug AS project_slug,mt.repository_slug,
      mt.host_id,h.name AS host_name,mt.runtime_identity,mt.signal_kind,mt.producer,
      mt.expected_interval_seconds,mt.desired_state,mt.kuma_monitor_key,
      km.name AS kuma_monitor_name,
      CASE
        WHEN mt.desired_state='EXCLUDED' THEN 'EXCLUDED'
        WHEN mt.kuma_monitor_key IS NULL THEN 'UNBOUND'
        WHEN km.seen_in_last_sync=0 THEN 'STALE_MONITOR'
        WHEN km.active=1 THEN 'BOUND_ACTIVE'
        WHEN km.active=0 THEN 'BOUND_INACTIVE'
        ELSE 'BOUND_UNKNOWN'
      END AS binding_state,
      mt.rationale,mt.source_ref,mt.last_verified_at,mt.notes
    FROM monitoring_targets mt
    LEFT JOIN projects p ON p.project_id=mt.project_id
    LEFT JOIN hosts h ON h.host_id=mt.host_id
    LEFT JOIN kuma_monitors km ON km.monitor_key=mt.kuma_monitor_key
/* monitoring_target_index(target_key,project_id,project_slug,repository_slug,host_id,host_name,runtime_identity,signal_kind,producer,expected_interval_seconds,desired_state,kuma_monitor_key,kuma_monitor_name,binding_state,rationale,source_ref,last_verified_at,notes) */;

CREATE VIEW telegram_notification_capability_index AS
    WITH x AS (
      SELECT 'explicit' kind,tc.capability_id entry_id,tc.project_id,p.slug project_slug,p.name project_name,p.status project_status,p.archived,
        'VERIFIED' strength,tc.mechanism,'telegram' mechanism_type,tc.status,NULL endpoint_ref,tc.source_ref,tc.explanation
      FROM telegram_project_capabilities tc JOIN projects p ON p.project_id=tc.project_id
      UNION ALL
      SELECT 'integration',i.integration_id,i.project_id,p.slug,p.name,p.status,p.archived,'CONFIGURED',i.name,i.type,i.status,i.endpoint_ref,NULL,i.notes
      FROM integrations i LEFT JOIN projects p ON p.project_id=i.project_id
      WHERE lower(coalesce(i.type,'')||' '||coalesce(i.name,'')||' '||coalesce(i.endpoint_ref,'')||' '||coalesce(i.notes,'')) LIKE '%telegram%'
      UNION ALL
      SELECT 'service',s.service_id,s.project_id,p.slug,p.name,p.status,p.archived,'CONFIGURED',s.name,coalesce(s.scope,'service'),s.state,NULL,s.source_ref,s.purpose
      FROM services s LEFT JOIN projects p ON p.project_id=s.project_id
      WHERE lower(coalesce(s.name,'')||' '||coalesce(s.scope,'')||' '||coalesce(s.unit,'')||' '||coalesce(s.runtime_path,'')||' '||coalesce(s.purpose,'')||' '||coalesce(s.source_ref,'')) LIKE '%telegram%'
      UNION ALL
      SELECT 'component',cast(pc.component_id AS TEXT),pc.project_id,p.slug,p.name,p.status,p.archived,'DOCUMENTED',pc.component,pc.type,NULL,NULL,pc.path,pc.purpose
      FROM project_components pc JOIN projects p ON p.project_id=pc.project_id
      WHERE lower(coalesce(pc.component,'')||' '||coalesce(pc.type,'')||' '||coalesce(pc.path,'')||' '||coalesce(pc.purpose,'')) LIKE '%telegram%'
      UNION ALL
      SELECT 'operation',cast(po.operation_id AS TEXT),po.project_id,p.slug,p.name,p.status,p.archived,'DOCUMENTED',po.operation,'operation',NULL,NULL,
        coalesce(po.workdir,'')||CASE WHEN coalesce(po.command,'')='' THEN '' ELSE ':'||po.command END,
        coalesce(po.scope,'')||CASE WHEN coalesce(po.notes,'')='' THEN '' ELSE ': '||po.notes END
      FROM project_operations po JOIN projects p ON p.project_id=po.project_id
      WHERE lower(coalesce(po.operation,'')||' '||coalesce(po.command,'')||' '||coalesce(po.scope,'')||' '||coalesce(po.host,'')||' '||coalesce(po.workdir,'')||' '||coalesce(po.notes,'')) LIKE '%telegram%'
    )
    SELECT kind AS entry_kind,entry_id,project_id,project_slug,project_name,project_status,archived AS project_archived,
      CASE WHEN project_id IS NULL THEN 'SHARED_OR_UNMAPPED_INFRASTRUCTURE' ELSE 'PROJECT_SCOPED' END project_mapping,
      strength AS evidence_strength,mechanism,mechanism_type,status,endpoint_ref,source_ref,explanation FROM x
/* telegram_notification_capability_index(entry_kind,entry_id,project_id,project_slug,project_name,project_status,project_archived,project_mapping,evidence_strength,mechanism,mechanism_type,status,endpoint_ref,source_ref,explanation) */;

CREATE VIEW telegram_notification_project_index AS
    SELECT project_id,project_slug,project_name,project_status,project_archived,
      CASE WHEN sum(evidence_strength='VERIFIED')>0 THEN 'VERIFIED'
           WHEN sum(evidence_strength='CONFIGURED' AND lower(coalesce(status,'')) NOT LIKE '%disabled%' AND lower(coalesce(status,'')) NOT LIKE '%removed%' AND lower(coalesce(status,'')) NOT LIKE '%not-found%' AND lower(coalesce(status,'')) NOT LIKE '%inactive%')>0 THEN 'CONFIGURED'
           WHEN sum(evidence_strength='DOCUMENTED')>0 THEN 'DOCUMENTED' ELSE 'DISABLED_OR_HISTORICAL' END capability_status,
      count(*) evidence_count,sum(evidence_strength='VERIFIED') verified_evidence_count,
      sum(evidence_strength='CONFIGURED') configured_evidence_count,sum(evidence_strength='DOCUMENTED') documented_evidence_count,
      group_concat(DISTINCT entry_kind||':'||entry_id||':'||mechanism) mechanisms,
      group_concat(DISTINCT coalesce(status,'')) statuses,group_concat(DISTINCT coalesce(endpoint_ref,'')) endpoint_refs,
      group_concat(DISTINCT coalesce(source_ref,'')) source_refs
    FROM telegram_notification_capability_index WHERE project_id IS NOT NULL
    GROUP BY project_id,project_slug,project_name,project_status,project_archived
/* telegram_notification_project_index(project_id,project_slug,project_name,project_status,project_archived,capability_status,evidence_count,verified_evidence_count,configured_evidence_count,documented_evidence_count,mechanisms,statuses,endpoint_refs,source_refs) */;

CREATE VIEW telegram_shared_infrastructure_index AS
    SELECT entry_kind,entry_id,evidence_strength,mechanism,mechanism_type,status,endpoint_ref,source_ref,explanation
    FROM telegram_notification_capability_index WHERE project_id IS NULL
/* telegram_shared_infrastructure_index(entry_kind,entry_id,evidence_strength,mechanism,mechanism_type,status,endpoint_ref,source_ref,explanation) */;

CREATE VIEW periodic_service_registry as
    select e.service_id,s.name,s.project_id,p.slug as project_slug,s.host_id,h.name as host_name,
      s.scope,e.timer_unit,e.service_unit,e.enabled_semantics,e.active_semantics,
      e.defining_path,e.source_line_start,e.source_line_end,e.source_kind,
      e.source_repository_id,e.source_relative_path,e.present,
      e.monitoring_decision,e.monitoring_status,e.monitoring_rationale,
      e.monitoring_target_key,mt.kuma_monitor_key,e.reconciled_at
    from periodic_service_evidence e join services s on s.service_id=e.service_id
    left join projects p on p.project_id=s.project_id left join hosts h on h.host_id=s.host_id
    left join monitoring_targets mt on mt.target_key=e.monitoring_target_key
/* periodic_service_registry(service_id,name,project_id,project_slug,host_id,host_name,scope,timer_unit,service_unit,enabled_semantics,active_semantics,defining_path,source_line_start,source_line_end,source_kind,source_repository_id,source_relative_path,present,monitoring_decision,monitoring_status,monitoring_rationale,monitoring_target_key,kuma_monitor_key,reconciled_at) */;

CREATE TRIGGER prompt_id_registry_no_delete
        BEFORE DELETE ON prompt_id_registry
        BEGIN
          SELECT RAISE(ABORT, 'PROMPT_ID_REUSE_FORBIDDEN');
        END;

CREATE TRIGGER prompt_id_identity_immutable
        BEFORE UPDATE OF
          prompt_id, parent_prompt_id, project_id, source, created_at_utc
        ON prompt_id_registry
        WHEN
          NEW.prompt_id IS NOT OLD.prompt_id
          OR NEW.parent_prompt_id IS NOT OLD.parent_prompt_id
          OR NEW.project_id IS NOT OLD.project_id
          OR NEW.source IS NOT OLD.source
          OR NEW.created_at_utc IS NOT OLD.created_at_utc
        BEGIN
          SELECT RAISE(ABORT, 'PROMPT_ID_IDENTITY_IMMUTABLE');
        END;

CREATE TRIGGER prompt_id_hash_immutable_after_set
        BEFORE UPDATE OF content_sha256 ON prompt_id_registry
        WHEN
          OLD.content_sha256 IS NOT NULL
          AND NEW.content_sha256 IS NOT OLD.content_sha256
        BEGIN
          SELECT RAISE(ABORT, 'PROMPT_ID_CONTENT_IMMUTABLE');
        END;

CREATE TRIGGER prompt_id_state_transition_guard
        BEFORE UPDATE OF status ON prompt_id_registry
        WHEN
          NEW.status IS NOT OLD.status
          AND NOT (
            (OLD.status='allocated' AND NEW.status IN ('materialized', 'cancelled'))
            OR
            (OLD.status='materialized' AND NEW.status IN ('used', 'cancelled'))
          )
        BEGIN
          SELECT RAISE(ABORT, 'PROMPT_ID_INVALID_STATE_TRANSITION');
        END;

CREATE TRIGGER prompt_id_events_no_update
        BEFORE UPDATE ON prompt_id_events
        BEGIN
          SELECT RAISE(ABORT, 'PROMPT_ID_EVENT_IMMUTABLE');
        END;

CREATE TRIGGER prompt_id_events_no_delete
        BEFORE DELETE ON prompt_id_events
        BEGIN
          SELECT RAISE(ABORT, 'PROMPT_ID_EVENT_IMMUTABLE');
        END;

CREATE TRIGGER prompt_id_allocation_requests_no_update
        BEFORE UPDATE ON prompt_id_allocation_requests
        BEGIN
          SELECT RAISE(ABORT, 'PROMPT_ID_REQUEST_IMMUTABLE');
        END;

CREATE TRIGGER prompt_id_allocation_requests_no_delete
        BEFORE DELETE ON prompt_id_allocation_requests
        BEGIN
          SELECT RAISE(ABORT, 'PROMPT_ID_REQUEST_IMMUTABLE');
        END;

CREATE TRIGGER prompt_id_event_allocated
        AFTER INSERT ON prompt_id_registry
        BEGIN
          INSERT INTO prompt_id_events(prompt_id, event_type)
          VALUES (NEW.prompt_id, 'allocated');
        END;

CREATE TRIGGER prompt_id_event_state_change
        AFTER UPDATE OF status ON prompt_id_registry
        WHEN NEW.status IS NOT OLD.status
        BEGIN
          INSERT INTO prompt_id_events(prompt_id, event_type)
          VALUES (NEW.prompt_id, NEW.status);
        END;

CREATE TRIGGER prompt_id_c3_readonly_prompt_id_registry_insert
                BEFORE INSERT ON prompt_id_registry BEGIN SELECT RAISE(ABORT,'PROMPT_ID_AUTHORITY_C3'); END;

CREATE TRIGGER prompt_id_c3_readonly_prompt_id_registry_update
                BEFORE UPDATE ON prompt_id_registry BEGIN SELECT RAISE(ABORT,'PROMPT_ID_AUTHORITY_C3'); END;

CREATE TRIGGER prompt_id_c3_readonly_prompt_id_events_insert
                BEFORE INSERT ON prompt_id_events BEGIN SELECT RAISE(ABORT,'PROMPT_ID_AUTHORITY_C3'); END;

CREATE TRIGGER prompt_id_c3_readonly_prompt_id_events_update
                BEFORE UPDATE ON prompt_id_events BEGIN SELECT RAISE(ABORT,'PROMPT_ID_AUTHORITY_C3'); END;

CREATE TRIGGER prompt_id_c3_readonly_prompt_id_allocation_requests_insert
                BEFORE INSERT ON prompt_id_allocation_requests BEGIN SELECT RAISE(ABORT,'PROMPT_ID_AUTHORITY_C3'); END;

CREATE TRIGGER prompt_id_c3_readonly_prompt_id_allocation_requests_update
                BEFORE UPDATE ON prompt_id_allocation_requests BEGIN SELECT RAISE(ABORT,'PROMPT_ID_AUTHORITY_C3'); END;

CREATE TRIGGER projects_archive_only
            BEFORE DELETE ON projects BEGIN
            SELECT RAISE(ABORT,'project identity is permanent; archive instead'); END;

CREATE TRIGGER projects_immutable_id
            BEFORE UPDATE OF project_id ON projects WHEN NEW.project_id<>OLD.project_id BEGIN
            SELECT RAISE(ABORT,'project_id is immutable'); END;

CREATE TRIGGER prompt_codex_no_delete BEFORE DELETE ON prompt_codex BEGIN SELECT RAISE(ABORT,'prompt IDs are reserved forever'); END;

CREATE TRIGGER prompt_codex_identity BEFORE UPDATE OF id,request_key,project_id,title,prompt_body,prompt_sha256,registration_sha256,is_goal,model,reasoning,megavault_mode,reserved_at ON prompt_codex BEGIN SELECT RAISE(ABORT,'registration is immutable'); END;

CREATE TRIGGER prompt_codex_analysis_consistency_insert BEFORE INSERT ON prompt_codex
 WHEN NOT ((NEW.analizzato=0 AND NEW.analyzed_at IS NULL AND NEW.analysis_source_sha256 IS NULL)
 OR (NEW.analizzato=1 AND NEW.analyzed_at IS NOT NULL AND NEW.analysis_source_sha256 IS NOT NULL))
 BEGIN SELECT RAISE(ABORT,'inconsistent analysis metadata'); END;

CREATE TRIGGER prompt_codex_analysis_consistency_update BEFORE UPDATE OF analizzato,analyzed_at,analysis_source_sha256 ON prompt_codex
 WHEN NOT ((NEW.analizzato=0 AND NEW.analyzed_at IS NULL AND NEW.analysis_source_sha256 IS NULL)
 OR (NEW.analizzato=1 AND NEW.analyzed_at IS NOT NULL AND NEW.analysis_source_sha256 IS NOT NULL))
 BEGIN SELECT RAISE(ABORT,'inconsistent analysis metadata'); END;

CREATE TRIGGER prompt_chat_metadata_immutable BEFORE UPDATE OF origin,prompt_kind ON prompt_codex
 BEGIN SELECT RAISE(ABORT,'registration is immutable'); END;

CREATE TRIGGER codex_chats_no_delete BEFORE DELETE ON codex_chats
 BEGIN SELECT RAISE(ABORT,'chat identity is permanent'); END;

CREATE TRIGGER codex_chats_identity BEFORE UPDATE OF chat_id ON codex_chats
 BEGIN SELECT RAISE(ABORT,'chat identity is immutable'); END;

CREATE TRIGGER prompt_codex_chats_no_delete BEFORE DELETE ON prompt_codex_chats
 BEGIN SELECT RAISE(ABORT,'chat binding is permanent'); END;

CREATE TRIGGER prompt_codex_chats_no_update BEFORE UPDATE ON prompt_codex_chats
 BEGIN SELECT RAISE(ABORT,'chat binding is immutable'); END;

CREATE TRIGGER codex_chat_findings_identity BEFORE UPDATE OF finding_id,chat_id,finding_key,created_at ON codex_chat_findings
 BEGIN SELECT RAISE(ABORT,'finding identity is immutable'); END;

CREATE TRIGGER codex_chat_findings_no_delete BEFORE DELETE ON codex_chat_findings
 BEGIN SELECT RAISE(ABORT,'finding history is permanent'); END;

CREATE TRIGGER codex_chat_history_no_update BEFORE UPDATE ON codex_chat_analysis_history
 BEGIN SELECT RAISE(ABORT,'analysis history is immutable'); END;

CREATE TRIGGER codex_chat_history_no_delete BEFORE DELETE ON codex_chat_analysis_history
 BEGIN SELECT RAISE(ABORT,'analysis history is permanent'); END;

CREATE TRIGGER git_history_no_update BEFORE UPDATE ON git_history
 BEGIN SELECT RAISE(ABORT,'Git history is append-only'); END;

CREATE TRIGGER git_history_no_delete BEFORE DELETE ON git_history
 BEGIN SELECT RAISE(ABORT,'Git history is append-only'); END;

CREATE TRIGGER git_repository_invalidate AFTER UPDATE ON repositories
 BEGIN UPDATE projects SET purificato=NULL,git_checked_at=NULL,git_fingerprint=NULL WHERE project_id IN (OLD.project_id,NEW.project_id); END;

CREATE TRIGGER git_exemption_invalidate_insert AFTER INSERT ON git_exemptions
 BEGIN UPDATE projects SET purificato=NULL,git_checked_at=NULL WHERE project_id=NEW.project_id; END;

CREATE TRIGGER git_exemption_invalidate_delete AFTER DELETE ON git_exemptions
 BEGIN UPDATE projects SET purificato=NULL,git_checked_at=NULL WHERE project_id=OLD.project_id; END;

CREATE TRIGGER git_exemption_invalidate_update AFTER UPDATE ON git_exemptions
 BEGIN UPDATE projects SET purificato=NULL,git_checked_at=NULL WHERE project_id IN (OLD.project_id,NEW.project_id); END;

CREATE TRIGGER prompt_codex_description_immutable BEFORE UPDATE ON prompt_codex_descriptions BEGIN SELECT RAISE(ABORT,'description is immutable'); END;

CREATE TRIGGER prompt_codex_description_no_delete BEFORE DELETE ON prompt_codex_descriptions BEGIN SELECT RAISE(ABORT,'description is permanent'); END;
