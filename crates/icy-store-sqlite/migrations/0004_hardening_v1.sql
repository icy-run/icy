-- Wave H0: Hardening & Usability schema additions
-- Tables: staged_actions (with state_precondition_json), agent_tokens, approval_grants (with auth_strength)

-- 1. Morning Outbox staged actions with stale-state drift precondition guard
CREATE TABLE IF NOT EXISTS staged_actions (
    stage_id                TEXT PRIMARY KEY NOT NULL,
    call_id                 TEXT NOT NULL UNIQUE,
    session_id              TEXT NOT NULL,
    agent_id                TEXT NOT NULL,
    namespaced_tool         TEXT NOT NULL,
    canonical_call_json     TEXT NOT NULL,
    body_sha256             TEXT NOT NULL CHECK (length(body_sha256) = 64),
    status                  TEXT NOT NULL DEFAULT 'pending'
                            CHECK (status IN ('pending', 'released', 'rejected_by_stale_state', 'rejected_by_user', 'expired')),
    staged_at               TEXT NOT NULL,
    updated_at              TEXT NOT NULL,
    state_precondition_json TEXT
);

CREATE INDEX IF NOT EXISTS idx_staged_actions_status_staged_at
    ON staged_actions (status, staged_at DESC);
CREATE INDEX IF NOT EXISTS idx_staged_actions_session_status
    ON staged_actions (session_id, status);

-- 2. Per-agent loopback bearer tokens (SHA-256 hashed; plaintext never stored)
CREATE TABLE IF NOT EXISTS agent_tokens (
    agent_id        TEXT PRIMARY KEY NOT NULL,
    token_sha256    BLOB NOT NULL UNIQUE CHECK (length(token_sha256) = 32),
    trusted_harness INTEGER NOT NULL DEFAULT 0 CHECK (trusted_harness IN (0, 1)),
    created_at      TEXT NOT NULL,
    revoked_at      TEXT
);

CREATE INDEX IF NOT EXISTS idx_agent_tokens_hash
    ON agent_tokens (token_sha256)
    WHERE revoked_at IS NULL;

-- 3. Scoped approval leases recording verified MFA channel auth_strength
CREATE TABLE IF NOT EXISTS approval_grants (
    grant_id        TEXT PRIMARY KEY NOT NULL,
    scope           TEXT NOT NULL CHECK (scope IN ('tool', 'tool_and_target', 'task', 'session')),
    namespaced_tool TEXT NOT NULL,
    task_id         TEXT,
    target_pattern  TEXT,
    max_uses        INTEGER CHECK (max_uses IS NULL OR max_uses > 0),
    uses_remaining  INTEGER CHECK (uses_remaining IS NULL OR uses_remaining >= 0),
    auth_strength   TEXT NOT NULL DEFAULT 'passkey'
                    CHECK (auth_strength IN ('passkey', 'totp', 'discord', 'sms')),
    expires_at      TEXT NOT NULL,
    created_at      TEXT NOT NULL,
    revoked_at      TEXT
);

CREATE INDEX IF NOT EXISTS idx_approval_grants_tool_expires
    ON approval_grants (namespaced_tool, expires_at)
    WHERE revoked_at IS NULL;
