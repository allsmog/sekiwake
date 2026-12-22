-- Released schema. Do not edit: existing databases never rerun it. Add a step to
-- UPGRADES in src/platform/db.rs, which also runs on databases created from this file.

CREATE TABLE IF NOT EXISTS targets (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    name       TEXT NOT NULL,
    repo_path  TEXT NOT NULL UNIQUE,
    live_url   TEXT NOT NULL DEFAULT '',
    allowlist  TEXT NOT NULL DEFAULT '[]',
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);

CREATE TABLE IF NOT EXISTS runs (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    target_id     INTEGER NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
    commit_sha    TEXT NOT NULL DEFAULT '',
    goal          TEXT NOT NULL,
    model         TEXT NOT NULL,
    provider      TEXT NOT NULL,
    limit_turns        INTEGER NOT NULL DEFAULT 25,
    input_tokens       INTEGER NOT NULL DEFAULT 0,
    output_tokens      INTEGER NOT NULL DEFAULT 0,
    cache_read_tokens  INTEGER NOT NULL DEFAULT 0,
    cache_write_tokens INTEGER NOT NULL DEFAULT 0,
    status        TEXT NOT NULL DEFAULT 'running'
                  CHECK (status IN ('running','completed','partial','stopped','failed')),
    stop_reason   TEXT NOT NULL DEFAULT '',
    created_at    TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    finished_at   TEXT
);

CREATE TABLE IF NOT EXISTS assets (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    target_id     INTEGER NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
    parent_id     INTEGER REFERENCES assets(id) ON DELETE SET NULL,
    kind          TEXT NOT NULL CHECK (kind IN (
                      'repo','module','entry_point','guard','sink','infra_module',
                      'host','service','endpoint','twin_service'
                  )),
    canonical_key TEXT NOT NULL,
    name          TEXT NOT NULL DEFAULT '',
    file_path     TEXT NOT NULL DEFAULT '',
    line_start    INTEGER,
    line_end      INTEGER,
    url           TEXT NOT NULL DEFAULT '',
    method        TEXT NOT NULL DEFAULT '',
    metadata      TEXT NOT NULL DEFAULT '{}',
    first_run_id  INTEGER REFERENCES runs(id) ON DELETE SET NULL,
    last_seen_at  TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    UNIQUE (target_id, kind, canonical_key)
);
CREATE INDEX IF NOT EXISTS idx_assets_target_kind ON assets(target_id, kind);

CREATE TABLE IF NOT EXISTS exploration_nodes (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id            INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    kind              TEXT NOT NULL CHECK (kind IN (
                          'begin','goal','intent','fact','finding','hint','digest'
                      )),
    state             TEXT NOT NULL DEFAULT 'open',
    priority          INTEGER NOT NULL DEFAULT 0,
    owner             TEXT NOT NULL DEFAULT '',
    payload           TEXT NOT NULL DEFAULT '{}',
    blocked_reason    TEXT NOT NULL DEFAULT '',
    content_version   INTEGER NOT NULL DEFAULT 0,
    cold_since_round  INTEGER,
    unclaim_token     TEXT,
    last_heartbeat_at TEXT,
    created_at        TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    updated_at        TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    completed_at      TEXT,
    CONSTRAINT ck_node_state CHECK (
        (kind='begin'   AND state IN ('open')) OR
        (kind='goal'    AND state IN ('open','met','abandoned')) OR
        (kind='intent'  AND state IN ('open','running','paused','done','blocked','exhausted','stopped','deleted')) OR
        (kind='fact'    AND state IN ('confirmed','dismissed','guard_verified')) OR
        (kind='finding' AND state IN ('confirmed','dismissed')) OR
        (kind='hint'    AND state IN ('active','consumed')) OR
        (kind='digest'  AND state IN ('active','superseded'))
    )
);
CREATE INDEX IF NOT EXISTS idx_nodes_run_kind_state ON exploration_nodes(run_id, kind, state);

CREATE TABLE IF NOT EXISTS exploration_edges (
    run_id     INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    src_id     INTEGER NOT NULL REFERENCES exploration_nodes(id) ON DELETE CASCADE,
    dst_id     INTEGER NOT NULL REFERENCES exploration_nodes(id) ON DELETE CASCADE,
    rel        TEXT NOT NULL CHECK (rel IN ('spawns','derived_from','yields','proves','covers')),
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    PRIMARY KEY (run_id, src_id, rel, dst_id),
    CHECK (src_id <> dst_id)
);
CREATE INDEX IF NOT EXISTS idx_edges_src ON exploration_edges(src_id, rel);
CREATE INDEX IF NOT EXISTS idx_edges_dst ON exploration_edges(dst_id, rel);

CREATE TABLE IF NOT EXISTS exploration_anchors (
    node_id   INTEGER NOT NULL REFERENCES exploration_nodes(id) ON DELETE CASCADE,
    asset_id  INTEGER NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    PRIMARY KEY (node_id, asset_id)
);
CREATE INDEX IF NOT EXISTS idx_anchors_asset ON exploration_anchors(asset_id);

CREATE TABLE IF NOT EXISTS activity (
    id                 INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id             INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    node_id            INTEGER REFERENCES exploration_nodes(id) ON DELETE SET NULL,
    worker             TEXT NOT NULL DEFAULT '',
    kind               TEXT NOT NULL,
    tool               TEXT NOT NULL DEFAULT '',
    tool_use_id        TEXT NOT NULL DEFAULT '',
    is_error           INTEGER NOT NULL DEFAULT 0,
    summary            TEXT NOT NULL DEFAULT '',
    detail             TEXT NOT NULL DEFAULT '',
    metadata           TEXT NOT NULL DEFAULT '{}',
    input_tokens       INTEGER NOT NULL DEFAULT 0,
    output_tokens      INTEGER NOT NULL DEFAULT 0,
    cache_read_tokens  INTEGER NOT NULL DEFAULT 0,
    cache_write_tokens INTEGER NOT NULL DEFAULT 0,
    created_at         TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);
CREATE INDEX IF NOT EXISTS idx_activity_run_node ON activity(run_id, node_id, id);

CREATE TABLE IF NOT EXISTS findings (
    id                   INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id               INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    node_id              INTEGER REFERENCES exploration_nodes(id) ON DELETE SET NULL,
    dedup_key            TEXT NOT NULL DEFAULT '',
    vuln_class           TEXT NOT NULL,
    name                 TEXT NOT NULL,
    severity             TEXT NOT NULL CHECK (severity IN ('critical','high','medium','low','info')),
    summary              TEXT NOT NULL,
    proof_level          TEXT NOT NULL DEFAULT 'source_trace'
                         CHECK (proof_level IN ('signal_only','source_trace','executed')),
    verification_status  TEXT NOT NULL DEFAULT 'unverified'
                         CHECK (verification_status IN ('verified','unverified','disproved','blocked')),
    counterevidence      TEXT NOT NULL DEFAULT '',
    confidence_rationale TEXT NOT NULL DEFAULT '',
    status               TEXT NOT NULL DEFAULT 'open'
                         CHECK (status IN ('open','confirmed','false_positive','fixed')),
    evidence_version     INTEGER NOT NULL DEFAULT 0,
    report_md            TEXT NOT NULL DEFAULT '',
    created_at           TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);
CREATE INDEX IF NOT EXISTS idx_findings_run ON findings(run_id, created_at DESC);

CREATE TABLE IF NOT EXISTS evidence_snapshots (
    id          TEXT PRIMARY KEY,
    kind        TEXT NOT NULL CHECK (kind IN ('code_slice','http_exchange','twin_log')),
    commit_sha  TEXT NOT NULL DEFAULT '',
    file_path   TEXT NOT NULL DEFAULT '',
    line_start  INTEGER,
    line_end    INTEGER,
    url         TEXT NOT NULL DEFAULT '',
    method      TEXT NOT NULL DEFAULT '',
    http_status INTEGER,
    req_head    TEXT NOT NULL DEFAULT '',
    resp_head   TEXT NOT NULL DEFAULT '',
    blob_sha256 TEXT NOT NULL,
    blob_len    INTEGER NOT NULL,
    resp_sha256 TEXT NOT NULL DEFAULT '',
    resp_len    INTEGER NOT NULL DEFAULT 0,
    captured_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);

CREATE TABLE IF NOT EXISTS finding_evidence_bindings (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    finding_id  INTEGER NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    snapshot_id TEXT NOT NULL REFERENCES evidence_snapshots(id),
    role        TEXT NOT NULL DEFAULT 'supporting'
                CHECK (role IN ('entry','hop','guard_gap','sink','reproducer','supporting')),
    note        TEXT NOT NULL DEFAULT '',
    position    INTEGER NOT NULL DEFAULT 0,
    UNIQUE (finding_id, snapshot_id, role)
);

CREATE TABLE IF NOT EXISTS finding_verifications (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    finding_id INTEGER NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    mode       TEXT NOT NULL CHECK (mode IN ('static_falsifier','live_url','digital_twin')),
    verdict    TEXT NOT NULL CHECK (verdict IN ('reproduced','disproved','inconclusive','blocked')),
    notes      TEXT NOT NULL DEFAULT '',
    twin_spec  TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);
