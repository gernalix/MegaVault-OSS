CREATE TABLE IF NOT EXISTS improvement_assessment (
 scan_id TEXT NOT NULL REFERENCES improvement_scan(id),
 improvement_id TEXT NOT NULL REFERENCES improvement(id),
 version TEXT NOT NULL, assessed_at TEXT NOT NULL,
 disposition TEXT NOT NULL, next_action TEXT NOT NULL,
 evidence_json TEXT NOT NULL CHECK(json_valid(evidence_json)),
 PRIMARY KEY(scan_id,improvement_id,version)
);
CREATE TABLE IF NOT EXISTS improvement_publication (
 recipe TEXT PRIMARY KEY, experiment_id TEXT NOT NULL REFERENCES improvement_experiment(id),
 project TEXT NOT NULL, task_id TEXT NOT NULL UNIQUE,
 status TEXT NOT NULL, base_sha TEXT NOT NULL, commit_sha TEXT,
 manifest_sha TEXT, checked_at TEXT NOT NULL, reason TEXT
);
CREATE VIEW IF NOT EXISTS improvement_autonomy_status AS
 SELECT i.id,i.status AS lifecycle,i.risk,i.priority,a.assessed_at,a.disposition,a.next_action,a.evidence_json
 FROM improvement i LEFT JOIN improvement_assessment a ON a.improvement_id=i.id AND a.rowid=(
 SELECT b.rowid FROM improvement_assessment b WHERE b.improvement_id=i.id ORDER BY b.assessed_at DESC,b.rowid DESC LIMIT 1);

CREATE TABLE IF NOT EXISTS improvement_contract_observation (
 scan_id TEXT NOT NULL REFERENCES improvement_scan(id), recipe TEXT NOT NULL,
 events INTEGER NOT NULL, conversations INTEGER NOT NULL,
 PRIMARY KEY(scan_id,recipe)
);
