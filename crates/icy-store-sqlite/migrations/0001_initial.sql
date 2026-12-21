-- Initial schema for icy-local embedded SQLite (WAL) store.
-- Tables: events, taint_ledger, artifact_taint, spend_ledger, tool_schema_pins, audit_log.

CREATE TABLE IF NOT EXISTS events (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    call_id         TEXT    NOT NULL,
    session_id      TEXT    NOT NULL,
    agent_id        TEXT    NOT NULL,
    upstream        TEXT    NOT NULL,
    tool            TEXT    NOT NULL,
    namespaced_tool TEXT    NOT NULL,
    verdict         TEXT    NOT NULL CHECK (verdict IN ('allow', 'ask', 'deny')),
    target          TEXT,
    metadata_json   TEXT    NOT NULL DEFAULT '{}',
    created_at      INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_events_session_tool_created
    ON events (session_id, namespaced_tool, created_at);
CREATE INDEX IF NOT EXISTS idx_events_agent_created
    ON events (agent_id, created_at);
CREATE INDEX IF NOT EXISTS idx_events_session_created
    ON events (session_id, created_at);
CREATE INDEX IF NOT EXISTS idx_events_agent_tool_created
    ON events (agent_id, namespaced_tool, created_at);
CREATE INDEX IF NOT EXISTS idx_events_call_id
    ON events (call_id);

CREATE TABLE IF NOT EXISTS taint_ledger (
    session_id           TEXT PRIMARY KEY,
    trust                TEXT NOT NULL CHECK (trust IN ('trusted', 'sanitized', 'derived', 'untrusted')),
    sens                 TEXT NOT NULL CHECK (sens IN ('public', 'sensitive')),
    tainted_sources_json TEXT NOT NULL,
    updated_at           TEXT NOT NULL
);

CREATE TRIGGER IF NOT EXISTS trg_taint_ledger_monotonic
BEFORE UPDATE ON taint_ledger
WHEN (
    (CASE NEW.trust
        WHEN 'trusted' THEN 0
        WHEN 'sanitized' THEN 1
        WHEN 'derived' THEN 2
        WHEN 'untrusted' THEN 3
     END)
    <
    (CASE OLD.trust
        WHEN 'trusted' THEN 0
        WHEN 'sanitized' THEN 1
        WHEN 'derived' THEN 2
        WHEN 'untrusted' THEN 3
     END)
    OR
    (CASE NEW.sens
        WHEN 'public' THEN 0
        WHEN 'sensitive' THEN 1
     END)
    <
    (CASE OLD.sens
        WHEN 'public' THEN 0
        WHEN 'sensitive' THEN 1
     END)
)
BEGIN
    SELECT RAISE(ABORT, 'taint_ledger is strictly monotonic');
END;

CREATE TABLE IF NOT EXISTS artifact_taint (
    artifact_key         TEXT NOT NULL,
    kind                 TEXT NOT NULL CHECK (kind IN ('file', 'memory')),
    trust                TEXT NOT NULL CHECK (trust IN ('trusted', 'sanitized', 'derived', 'untrusted')),
    sens                 TEXT NOT NULL CHECK (sens IN ('public', 'sensitive')),
    tainted_sources_json TEXT NOT NULL,
    updated_at           TEXT NOT NULL,
    PRIMARY KEY (artifact_key, kind)
);

CREATE INDEX IF NOT EXISTS idx_artifact_taint_kind_updated
    ON artifact_taint (kind, updated_at);

CREATE TRIGGER IF NOT EXISTS trg_artifact_taint_monotonic
BEFORE UPDATE ON artifact_taint
WHEN (
    (CASE NEW.trust
        WHEN 'trusted' THEN 0
        WHEN 'sanitized' THEN 1
        WHEN 'derived' THEN 2
        WHEN 'untrusted' THEN 3
     END)
    <
    (CASE OLD.trust
        WHEN 'trusted' THEN 0
        WHEN 'sanitized' THEN 1
        WHEN 'derived' THEN 2
        WHEN 'untrusted' THEN 3
     END)
    OR
    (CASE NEW.sens
        WHEN 'public' THEN 0
        WHEN 'sensitive' THEN 1
     END)
    <
    (CASE OLD.sens
        WHEN 'public' THEN 0
        WHEN 'sensitive' THEN 1
     END)
)
BEGIN
    SELECT RAISE(ABORT, 'artifact_taint is strictly monotonic');
END;

CREATE TABLE IF NOT EXISTS spend_ledger (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    idempotency_key TEXT    NOT NULL UNIQUE,
    call_id         TEXT    NOT NULL,
    session_id      TEXT    NOT NULL,
    agent_id        TEXT    NOT NULL,
    user_id         TEXT    NOT NULL,
    payee           TEXT    NOT NULL,
    amount_decimal  TEXT    NOT NULL,
    currency        TEXT    NOT NULL,
    created_at      INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_spend_session_currency
    ON spend_ledger (session_id, currency, created_at);
CREATE INDEX IF NOT EXISTS idx_spend_agent_currency_created
    ON spend_ledger (agent_id, currency, created_at);
CREATE INDEX IF NOT EXISTS idx_spend_user_currency_created
    ON spend_ledger (user_id, currency, created_at);
CREATE INDEX IF NOT EXISTS idx_spend_user_payee
    ON spend_ledger (user_id, payee);

CREATE TABLE IF NOT EXISTS tool_schema_pins (
    namespaced_tool TEXT PRIMARY KEY,
    upstream        TEXT NOT NULL,
    tool            TEXT NOT NULL,
    schema_sha256   TEXT NOT NULL CHECK (length(schema_sha256) = 64),
    schema_json     TEXT NOT NULL,
    pinned_at       TEXT NOT NULL,
    updated_at      TEXT NOT NULL,
    UNIQUE (upstream, tool)
);

CREATE TABLE IF NOT EXISTS audit_log (
    id                    INTEGER PRIMARY KEY AUTOINCREMENT,
    call_id               TEXT    NOT NULL UNIQUE,
    session_id            TEXT    NOT NULL,
    agent_id              TEXT    NOT NULL,
    namespaced_tool       TEXT    NOT NULL,
    canonical_args_sha256 TEXT    NOT NULL CHECK (length(canonical_args_sha256) = 64),
    ring0_verdict         TEXT    NOT NULL CHECK (ring0_verdict IN ('allow', 'ask', 'deny')),
    pdp_verdict           TEXT    NOT NULL CHECK (pdp_verdict IN ('allow', 'ask', 'deny')),
    jev_probs_json        TEXT,
    second_judge_verdict  TEXT    CHECK (second_judge_verdict IS NULL OR second_judge_verdict IN ('allow', 'ask', 'deny')),
    final_verdict         TEXT    NOT NULL CHECK (final_verdict IN ('allow', 'ask', 'deny')),
    taint_trust           TEXT    NOT NULL CHECK (taint_trust IN ('trusted', 'sanitized', 'derived', 'untrusted')),
    taint_sens            TEXT    NOT NULL CHECK (taint_sens IN ('public', 'sensitive')),
    tainted_sources_json  TEXT    NOT NULL,
    latency_ms            INTEGER NOT NULL CHECK (latency_ms >= 0),
    approved_by           TEXT,
    created_at            TEXT    NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_log_created
    ON audit_log (created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_audit_log_session_created
    ON audit_log (session_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_log_agent_created
    ON audit_log (agent_id, created_at DESC);

CREATE TRIGGER IF NOT EXISTS trg_audit_log_no_update
BEFORE UPDATE ON audit_log
BEGIN
    SELECT RAISE(ABORT, 'audit_log is append-only');
END;

CREATE TRIGGER IF NOT EXISTS trg_audit_log_no_delete
BEFORE DELETE ON audit_log
BEGIN
    SELECT RAISE(ABORT, 'audit_log is append-only');
END;

CREATE TRIGGER IF NOT EXISTS trg_audit_log_monotone_insert
BEFORE INSERT ON audit_log
WHEN (
    CASE NEW.final_verdict WHEN 'allow' THEN 0 WHEN 'ask' THEN 1 WHEN 'deny' THEN 2 END
    < MAX(
        CASE NEW.ring0_verdict WHEN 'allow' THEN 0 WHEN 'ask' THEN 1 WHEN 'deny' THEN 2 END,
        CASE NEW.pdp_verdict WHEN 'allow' THEN 0 WHEN 'ask' THEN 1 WHEN 'deny' THEN 2 END,
        CASE COALESCE(NEW.second_judge_verdict, 'allow') WHEN 'allow' THEN 0 WHEN 'ask' THEN 1 WHEN 'deny' THEN 2 END
    )
)
BEGIN
    SELECT RAISE(ABORT, 'audit_log final_verdict violates monotonicity');
END;
