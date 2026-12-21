-- Vault canary token metadata (hashes only; never plaintext secrets) and audit log vault columns.

CREATE TABLE IF NOT EXISTS canary_tokens (
    canary_id     TEXT PRIMARY KEY,
    session_id    TEXT NOT NULL,
    kind          TEXT NOT NULL CHECK (kind IN ('aws_key', 'api_key', 'decoy_email', 'decoy_url')),
    value_sha256  BLOB NOT NULL CHECK (length(value_sha256) = 32),
    source_path   TEXT,
    created_at    TEXT NOT NULL,
    tripped_at    TEXT
);

CREATE INDEX IF NOT EXISTS idx_canary_tokens_session ON canary_tokens (session_id);

ALTER TABLE audit_log ADD COLUMN sealed_handles_count INTEGER NOT NULL DEFAULT 0 CHECK (sealed_handles_count >= 0);
ALTER TABLE audit_log ADD COLUMN canary_tripped_json TEXT;
