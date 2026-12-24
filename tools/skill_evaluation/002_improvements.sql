-- Additive extension to the existing evaluation registry; old readers keep version 1.
CREATE TABLE IF NOT EXISTS improvement (
 id TEXT PRIMARY KEY, problem TEXT NOT NULL, solution TEXT NOT NULL,
 first_seen TEXT NOT NULL, last_seen TEXT NOT NULL, status TEXT NOT NULL,
 risk TEXT NOT NULL, priority REAL, estimated_seconds REAL, estimated_tokens REAL,
 confidence TEXT NOT NULL, owner_repo TEXT, component TEXT,
 attempts INTEGER NOT NULL DEFAULT 0, reason TEXT
);
CREATE TABLE IF NOT EXISTS improvement_signal (
 signal TEXT PRIMARY KEY, improvement_id TEXT NOT NULL REFERENCES improvement(id),
 problem_class TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS improvement_scan (
 id TEXT PRIMARY KEY, observed_at TEXT NOT NULL, source_digest TEXT NOT NULL,
 coverage_json TEXT NOT NULL CHECK(json_valid(coverage_json))
);
CREATE TABLE IF NOT EXISTS improvement_detection (
 scan_id TEXT NOT NULL REFERENCES improvement_scan(id),
 signal TEXT NOT NULL REFERENCES improvement_signal(signal),
 occurrences INTEGER NOT NULL, conversations INTEGER NOT NULL,
 priority REAL NOT NULL, risk TEXT NOT NULL, details_json TEXT NOT NULL CHECK(json_valid(details_json)),
 PRIMARY KEY(scan_id, signal)
);
CREATE TABLE IF NOT EXISTS improvement_origin (
 scan_id TEXT NOT NULL, signal TEXT NOT NULL, conversation TEXT NOT NULL,
 revision TEXT NOT NULL, locator TEXT, occurrences INTEGER NOT NULL,
 PRIMARY KEY(scan_id,signal,conversation),
 FOREIGN KEY(scan_id,signal) REFERENCES improvement_detection(scan_id,signal)
);
CREATE TABLE IF NOT EXISTS improvement_experiment (
 id TEXT PRIMARY KEY, improvement_id TEXT NOT NULL REFERENCES improvement(id),
 registered_at TEXT NOT NULL, ended_at TEXT, status TEXT NOT NULL,
 plan_json TEXT NOT NULL CHECK(json_valid(plan_json)),
 result_json TEXT CHECK(json_valid(result_json)), evidence_class TEXT NOT NULL,
 sample_size INTEGER, effect REAL, interval_low REAL, interval_high REAL,
 base_version TEXT, candidate_version TEXT, commit_sha TEXT, method TEXT NOT NULL,
 reason TEXT
);
CREATE TABLE IF NOT EXISTS improvement_trial (
 experiment_id TEXT NOT NULL REFERENCES improvement_experiment(id),
 unit TEXT NOT NULL, arm TEXT NOT NULL, metrics_json TEXT NOT NULL CHECK(json_valid(metrics_json)),
 PRIMARY KEY(experiment_id,unit,arm)
);
CREATE TABLE IF NOT EXISTS improvement_event (
 id INTEGER PRIMARY KEY, improvement_id TEXT NOT NULL REFERENCES improvement(id),
 experiment_id TEXT REFERENCES improvement_experiment(id), at TEXT NOT NULL,
 action TEXT NOT NULL, detail TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS improvement_policy (
 recipe TEXT PRIMARY KEY, improvement_id TEXT NOT NULL REFERENCES improvement(id),
 experiment_id TEXT NOT NULL REFERENCES improvement_experiment(id),
 active INTEGER NOT NULL CHECK(active IN (0,1)), changed_at TEXT NOT NULL,
 last_check TEXT, version TEXT NOT NULL, classifier_sha TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS improvement_cost (
 id INTEGER PRIMARY KEY, cost_key TEXT UNIQUE, scan_id TEXT REFERENCES improvement_scan(id),
 experiment_id TEXT REFERENCES improvement_experiment(id), at TEXT NOT NULL,
 phase TEXT NOT NULL, elapsed_seconds REAL NOT NULL, cpu_seconds REAL,
 peak_rss_kib INTEGER, tokens INTEGER, manual_interventions INTEGER,
 note TEXT NOT NULL
);
CREATE VIEW IF NOT EXISTS improvement_overview AS
 SELECT i.*, (SELECT count(*) FROM improvement_signal s WHERE s.improvement_id=i.id) AS signals,
 (SELECT count(*) FROM improvement_experiment e WHERE e.improvement_id=i.id) AS experiments
 FROM improvement i;
CREATE VIEW IF NOT EXISTS improvement_results AS
 SELECT e.*, i.problem, i.solution FROM improvement_experiment e JOIN improvement i ON i.id=e.improvement_id;

CREATE VIEW IF NOT EXISTS improvement_latest_frequency AS
 SELECT s.improvement_id, d.scan_id, count(DISTINCT o.conversation) AS conversations,
 count(DISTINCT d.signal) AS signal_count, max(d.priority) AS discovery_score
 FROM improvement_detection d JOIN improvement_signal s USING(signal)
 JOIN improvement_origin o ON o.scan_id=d.scan_id AND o.signal=d.signal
 WHERE d.scan_id=(SELECT id FROM improvement_scan ORDER BY observed_at DESC,id DESC LIMIT 1)
 GROUP BY s.improvement_id,d.scan_id;
CREATE VIEW IF NOT EXISTS improvement_costs AS
 SELECT phase,count(*) AS measurements,sum(elapsed_seconds) AS elapsed_seconds,
 sum(cpu_seconds) AS cpu_seconds,max(peak_rss_kib) AS peak_rss_kib,sum(tokens) AS measured_tokens
 FROM improvement_cost GROUP BY phase;
CREATE TABLE IF NOT EXISTS improvement_runtime_observation (
 scan_id TEXT NOT NULL REFERENCES improvement_scan(id), client TEXT NOT NULL,
 conversations INTEGER NOT NULL, operations INTEGER, reported_failures INTEGER,
 expected_empty_search INTEGER, repetitions INTEGER, user_messages INTEGER,
 policy_active INTEGER NOT NULL, PRIMARY KEY(scan_id,client)
);
