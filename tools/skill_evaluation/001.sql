BEGIN IMMEDIATE;

CREATE TABLE IF NOT EXISTS inventory (
    id TEXT PRIMARY KEY,
    observed_at TEXT NOT NULL,
    hostname_label TEXT NOT NULL,
    codex_version TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS skill_revision (
    revision_id INTEGER PRIMARY KEY,
    path TEXT NOT NULL,
    revision TEXT NOT NULL,
    name TEXT NOT NULL,
    purpose TEXT NOT NULL,
    origin TEXT NOT NULL,
    version TEXT,
    source_commit TEXT,
    manifest_sha256 TEXT NOT NULL,
    files_json TEXT NOT NULL CHECK (json_valid(files_json)),
    UNIQUE (path, revision)
);

CREATE TABLE IF NOT EXISTS inventory_skill (
    inventory_id TEXT NOT NULL REFERENCES inventory(id),
    revision_id INTEGER NOT NULL REFERENCES skill_revision(revision_id),
    availability_json TEXT NOT NULL CHECK (json_valid(availability_json)),
    PRIMARY KEY (inventory_id, revision_id)
);

CREATE TABLE IF NOT EXISTS dataset (
    sha256 TEXT PRIMARY KEY,
    label TEXT NOT NULL,
    version TEXT NOT NULL,
    manifest_json TEXT NOT NULL CHECK (json_valid(manifest_json))
);

CREATE TABLE IF NOT EXISTS run (
    run_id INTEGER PRIMARY KEY,
    inventory_id TEXT NOT NULL REFERENCES inventory(id),
    revision_id INTEGER REFERENCES skill_revision(revision_id),
    dataset_sha256 TEXT REFERENCES dataset(sha256),
    tier INTEGER NOT NULL CHECK (tier BETWEEN 1 AND 3),
    backend TEXT NOT NULL,
    evaluator_revision TEXT NOT NULL,
    started_at TEXT NOT NULL,
    finished_at TEXT,
    status TEXT NOT NULL CHECK (status IN ('running','completed','incomplete','failed')),
    config_json TEXT NOT NULL CHECK (json_valid(config_json)),
    result_json TEXT CHECK (json_valid(result_json)),
    exit_code INTEGER
);

CREATE TABLE IF NOT EXISTS evidence (
    run_id INTEGER NOT NULL REFERENCES run(run_id),
    path TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    bytes INTEGER NOT NULL,
    PRIMARY KEY (run_id, path)
);

CREATE TABLE IF NOT EXISTS observation (
    run_id INTEGER NOT NULL REFERENCES run(run_id),
    scenario TEXT NOT NULL,
    arm TEXT NOT NULL,
    repeat INTEGER NOT NULL,
    metrics_json TEXT NOT NULL CHECK (json_valid(metrics_json)),
    PRIMARY KEY (run_id, scenario, arm, repeat)
);

CREATE TABLE IF NOT EXISTS comparison (
    run_id INTEGER NOT NULL REFERENCES run(run_id),
    subject_revision_id INTEGER NOT NULL REFERENCES skill_revision(revision_id),
    compared_to TEXT NOT NULL,
    details_json TEXT NOT NULL CHECK (json_valid(details_json)),
    PRIMARY KEY (run_id, subject_revision_id, compared_to)
);

CREATE TABLE IF NOT EXISTS recommendation (
    run_id INTEGER NOT NULL REFERENCES run(run_id),
    revision_id INTEGER NOT NULL REFERENCES skill_revision(revision_id),
    classification TEXT NOT NULL,
    basis TEXT NOT NULL,
    lift REAL,
    PRIMARY KEY (run_id, revision_id)
);

PRAGMA user_version = 1;
COMMIT;
