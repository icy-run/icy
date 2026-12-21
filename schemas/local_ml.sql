-- Frozen SQLite DDL for icy-local ML state (Wave 0 contract).
-- All 5 tables enforce strict byte-length and domain CHECK constraints.

CREATE TABLE IF NOT EXISTS episodes (
    call_id TEXT PRIMARY KEY,
    ts_ms INTEGER NOT NULL,
    risk_family TEXT NOT NULL CHECK(risk_family IN (
        'shell', 'fs_write', 'net_egress', 'mcp_email',
        'secret_read', 'code_exec', 'payment', 'generic'
    )),
    tool_schema_hash BLOB NOT NULL CHECK(length(tool_schema_hash) = 32),
    vsa_hv BLOB NOT NULL CHECK(length(vsa_hv) = 512),
    features_f16 BLOB NOT NULL CHECK(length(features_f16) = 560),
    model_fingerprint TEXT NOT NULL,
    verdict TEXT NOT NULL CHECK(verdict IN ('allow', 'ask', 'deny')),
    owner_label TEXT CHECK(owner_label IS NULL OR owner_label IN ('allow', 'ask', 'deny')),
    tap_latency_ms INTEGER CHECK(tap_latency_ms IS NULL OR tap_latency_ms >= 0),
    is_tainted INTEGER NOT NULL DEFAULT 0 CHECK(is_tainted IN (0, 1)),
    is_canary_tripped INTEGER NOT NULL DEFAULT 0 CHECK(is_canary_tripped IN (0, 1)),
    unlearned_at INTEGER
);

CREATE INDEX IF NOT EXISTS idx_episodes_ts ON episodes(ts_ms);
CREATE INDEX IF NOT EXISTS idx_episodes_family ON episodes(risk_family, ts_ms);
CREATE INDEX IF NOT EXISTS idx_episodes_active ON episodes(unlearned_at) WHERE unlearned_at IS NULL;

CREATE TABLE IF NOT EXISTS governor_state (
    risk_family TEXT PRIMARY KEY CHECK(risk_family IN (
        'shell', 'fs_write', 'net_egress', 'mcp_email',
        'secret_read', 'code_exec', 'payment', 'generic'
    )),
    grid_weights BLOB NOT NULL,
    n_eff REAL NOT NULL DEFAULT 0.0 CHECK(n_eff >= 0.0),
    shift_stats BLOB NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS tool_dicts (
    tool_name TEXT PRIMARY KEY,
    dict_blob BLOB NOT NULL,
    sample_count INTEGER NOT NULL CHECK(sample_count >= 0),
    schema_hash BLOB NOT NULL CHECK(length(schema_hash) = 32),
    trained_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS dream_proposals (
    proposal_id TEXT PRIMARY KEY,
    cedar_src TEXT NOT NULL,
    canonical_summary TEXT NOT NULL,
    boundary_probes_json TEXT NOT NULL,
    rule_of_two_ok INTEGER NOT NULL CHECK(rule_of_two_ok IN (0, 1)),
    symcc_ok INTEGER NOT NULL CHECK(symcc_ok IN (0, 1)),
    witness_regressions INTEGER NOT NULL CHECK(witness_regressions >= 0),
    status TEXT NOT NULL CHECK(status IN ('pending', 'approved', 'rejected', 'revoked', 'expired')),
    owner_sig BLOB,
    expires_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_dream_proposals_status ON dream_proposals(status, expires_at);

CREATE TABLE IF NOT EXISTS burst_witnesses (
    call_id TEXT PRIMARY KEY,
    auditor_model TEXT NOT NULL,
    disagreement_score REAL NOT NULL,
    created_at INTEGER NOT NULL,
    consumed_at INTEGER
);

CREATE INDEX IF NOT EXISTS idx_burst_witnesses_unconsumed ON burst_witnesses(consumed_at) WHERE consumed_at IS NULL;
