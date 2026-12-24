-- Same SQLite owner, same lock and same experiment ledger. No second queue.
CREATE TABLE improvement_case_cache (
  conversation TEXT PRIMARY KEY, revision TEXT NOT NULL, recipe TEXT NOT NULL,
  facts TEXT NOT NULL CHECK(json_valid(facts))
);
CREATE TABLE improvement_case_evidence (
  id TEXT PRIMARY KEY, improvement_id TEXT NOT NULL REFERENCES improvement(id),
  scan_id TEXT NOT NULL REFERENCES improvement_scan(id),
  recorded_at TEXT NOT NULL, recipe TEXT NOT NULL,
  facts TEXT NOT NULL CHECK(json_valid(facts)),
  procedures TEXT NOT NULL CHECK(json_valid(procedures)),
  UNIQUE(improvement_id,id)
);
CREATE TABLE improvement_case_subject (
  evidence_id TEXT NOT NULL REFERENCES improvement_case_evidence(id),
  experiment_id TEXT NOT NULL REFERENCES improvement_experiment(id),
  stage TEXT NOT NULL, PRIMARY KEY(evidence_id,experiment_id)
);
CREATE TABLE improvement_case_decision (
  id INTEGER PRIMARY KEY,
  evidence_id TEXT NOT NULL REFERENCES improvement_case_evidence(id),
  at TEXT NOT NULL, status TEXT NOT NULL, diagnosis TEXT NOT NULL,
  attempted TEXT NOT NULL, intervention TEXT, demonstrated TEXT,
  limitation TEXT, next_action TEXT NOT NULL, basis TEXT NOT NULL,
  details TEXT NOT NULL CHECK(json_valid(details))
);
CREATE INDEX improvement_case_latest ON improvement_case_decision(evidence_id,id DESC);
CREATE INDEX improvement_case_actions ON improvement_case_subject(experiment_id,stage);
CREATE VIEW improvement_case_history AS
  SELECT d.id AS decision_id, e.improvement_id AS id, d.at, d.status, d.diagnosis,
         d.attempted, d.intervention, d.demonstrated, d.limitation, d.next_action,
         d.basis, d.details, e.facts, e.procedures, e.scan_id, d.evidence_id
    FROM improvement_case_decision d JOIN improvement_case_evidence e ON d.evidence_id=e.id;
CREATE VIEW improvement_case_status AS
  SELECT c.id, coalesce(i.priority,c.priority) AS priority, c.priority AS original_priority,
         c.risk, c.review_status AS initial_route, h.status, h.diagnosis, h.attempted,
         h.intervention, h.demonstrated, h.limitation, h.next_action, h.basis, h.at,
         h.facts, h.procedures, h.details, h.evidence_id, h.scan_id, h.decision_id
    FROM improvement_codex_status c JOIN improvement i ON i.id=c.id
    LEFT JOIN improvement_case_history h ON h.decision_id=(
      SELECT max(d.id) FROM improvement_case_evidence e JOIN improvement_case_decision d
      ON d.evidence_id=e.id WHERE e.improvement_id=c.id);
CREATE VIEW improvement_case_tests AS
  SELECT i.improvement_id AS id, s.stage, e.id AS experiment_id, e.registered_at,
         e.ended_at, e.status, e.method, e.evidence_class, e.sample_size, e.effect,
         e.base_version,e.candidate_version,e.commit_sha,e.plan_json,e.result_json,e.reason,
         i.id AS evidence_id
    FROM improvement_case_subject s JOIN improvement_case_evidence i ON i.id=s.evidence_id
    JOIN improvement_experiment e ON e.id=s.experiment_id;

CREATE VIEW improvement_cost_coverage AS
  SELECT phase, count(*) AS receipts, sum(tokens) AS measured_tokens,
         count(*)-count(tokens) AS unmeasured,
         CASE WHEN count(tokens)=count(*) THEN sum(tokens) END AS complete_tokens
    FROM improvement_cost GROUP BY phase;
CREATE VIEW improvement_fixture_checks AS
  SELECT e.improvement_id, e.id, e.status,e.sample_size,e.effect,
         json_extract(e.result_json,'$.wins') AS wins,
         json_extract(e.result_json,'$.losses') AS losses,
         coalesce(json_extract(e.result_json,'$.win_ci'),json_extract(e.result_json,'$.win_rate_ci')) AS wins_interval,
         coalesce(json_extract(e.result_json,'$.regression_ci'),json_extract(e.result_json,'$.regression_rate_ci')) AS losses_interval,
         coalesce(json_extract(e.result_json,'$.audit'),json_extract(x.detail,'$.audit')) AS paired_audit
    FROM improvement_experiment e LEFT JOIN improvement_event x ON x.experiment_id=e.id
                         AND x.action='win_interval_relabelled'
    WHERE e.evidence_class='controlled_fixture' AND
         (json_extract(e.result_json,'$.win_ci') IS NOT NULL OR json_extract(e.result_json,'$.win_rate_ci') IS NOT NULL);

CREATE TABLE improvement_lesson (
    recipe TEXT PRIMARY KEY, evidence_id TEXT NOT NULL REFERENCES improvement_case_evidence(id),
    experiment_id TEXT NOT NULL UNIQUE REFERENCES improvement_experiment(id),
    version TEXT NOT NULL, selected TEXT NOT NULL, baseline TEXT NOT NULL, proof TEXT NOT NULL,
    promoted_at TEXT NOT NULL
);
CREATE TABLE improvement_lesson_retraction (
    recipe TEXT PRIMARY KEY, version TEXT NOT NULL, at TEXT NOT NULL, reason TEXT NOT NULL
);
CREATE VIEW improvement_lesson_catalog AS
 SELECT l.recipe,l.version, e.improvement_id, e.commit_sha, l.experiment_id,l.evidence_id,
        l.selected,l.baseline,l.promoted_at,p.last_check,e.sample_size,e.effect,
        CASE WHEN r.recipe IS NOT NULL THEN 'revoked'
             WHEN p.active=1 AND p.version=l.version AND p.experiment_id=l.experiment_id AND e.status='passed'
             AND julianday(p.last_check) BETWEEN julianday('now','-48 hours') AND julianday('now')
             AND NOT EXISTS(SELECT 1 FROM improvement_event x WHERE x.experiment_id=e.id
                         AND x.action IN ('rollback','withdraw','suspend','correct','revoke'))
             THEN 'eligible' ELSE 'inactive' END AS state,r.reason
 FROM improvement_lesson l JOIN improvement_experiment e ON e.id=l.experiment_id
 LEFT JOIN improvement_policy p ON p.recipe=l.recipe LEFT JOIN improvement_lesson_retraction r ON r.recipe=l.recipe;
