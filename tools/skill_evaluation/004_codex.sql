-- Codex attempts share the existing experiment, trial, publication and cost ledger.
CREATE TABLE IF NOT EXISTS improvement_codex_review (
  id TEXT PRIMARY KEY,
  scan_id TEXT NOT NULL REFERENCES improvement_scan(id),
  improvement_id TEXT NOT NULL REFERENCES improvement(id),
  reviewed_at TEXT NOT NULL,
  evidence_hash TEXT NOT NULL,
  observations_json TEXT NOT NULL CHECK(json_valid(observations_json)),
  priority REAL NOT NULL, risk TEXT NOT NULL, status TEXT NOT NULL,
  investigation_id TEXT REFERENCES improvement_experiment(id),
  probe TEXT, hypothesis TEXT, decision TEXT, reason TEXT,
  UNIQUE(improvement_id, evidence_hash)
);
CREATE INDEX IF NOT EXISTS improvement_codex_by_issue
  ON improvement_codex_review(improvement_id, reviewed_at DESC);
CREATE TABLE IF NOT EXISTS improvement_codex_run (
  experiment_id TEXT PRIMARY KEY REFERENCES improvement_experiment(id),
  purpose TEXT NOT NULL, model TEXT NOT NULL, reasoning TEXT NOT NULL,
  client TEXT NOT NULL, challenge_sha TEXT NOT NULL,
  attempt INTEGER NOT NULL, input_tokens INTEGER, cached_tokens INTEGER, output_tokens INTEGER,
  exit_code INTEGER, version TEXT NOT NULL, output_sha TEXT,
  response_json TEXT CHECK(response_json IS NULL OR json_valid(response_json)),
  UNIQUE(purpose,challenge_sha,attempt)
);
CREATE TABLE IF NOT EXISTS improvement_codex_subject (
  experiment_id TEXT NOT NULL REFERENCES improvement_experiment(id),
  review_id TEXT NOT NULL REFERENCES improvement_codex_review(id),
  PRIMARY KEY(experiment_id,review_id)
);
CREATE VIEW IF NOT EXISTS improvement_codex_status AS
  SELECT i.id,i.status AS lifecycle,c.priority,c.risk,c.status AS review_status,c.reviewed_at,
         c.hypothesis,c.probe,c.decision,c.reason,c.observations_json,c.investigation_id,
         c.id AS review_id
  FROM improvement i JOIN improvement_codex_review c ON c.rowid=(
    SELECT b.rowid FROM improvement_codex_review b WHERE b.improvement_id=i.id
    ORDER BY b.reviewed_at DESC,b.rowid DESC LIMIT 1);
CREATE VIEW IF NOT EXISTS improvement_codex_history AS
  SELECT c.improvement_id,e.id AS experiment_id,e.registered_at,e.ended_at,r.purpose,
         r.model,r.reasoning,r.client,r.attempt,e.status,e.evidence_class,e.method,
         e.sample_size,e.effect,e.commit_sha,e.reason,r.input_tokens,r.cached_tokens,
         r.output_tokens,e.plan_json,e.result_json
    FROM improvement_codex_subject s JOIN improvement_codex_review c ON c.id=s.review_id
    JOIN improvement_experiment e ON e.id=s.experiment_id
    JOIN improvement_codex_run r ON e.id=r.experiment_id;
