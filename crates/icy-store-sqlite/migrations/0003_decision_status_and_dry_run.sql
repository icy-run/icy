-- Explicit DecisionStatus telemetry on audit_log, task_id persistence for run summaries,
-- and indexed dry_run_hits table for shadow-rule impact aggregation.

ALTER TABLE audit_log
    ADD COLUMN decision_status TEXT NOT NULL DEFAULT 'staged'
    CHECK (decision_status IN (
        'allowed_policy',
        'denied',
        'staged',
        'dry_run_would_deny',
        'dry_run_would_ask',
        'errored_fail_closed'
    ));

ALTER TABLE audit_log
    ADD COLUMN task_id TEXT;

CREATE INDEX IF NOT EXISTS idx_audit_log_task_created
    ON audit_log (task_id, created_at DESC);

CREATE TABLE IF NOT EXISTS dry_run_hits (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    call_id         TEXT    NOT NULL,
    agent_id        TEXT    NOT NULL,
    namespaced_tool TEXT    NOT NULL,
    rule_id         TEXT    NOT NULL,
    would_verdict   TEXT    NOT NULL CHECK (would_verdict IN ('ask', 'deny')),
    created_at      INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_dry_run_hits_created
    ON dry_run_hits (created_at);

CREATE INDEX IF NOT EXISTS idx_dry_run_hits_group
    ON dry_run_hits (agent_id, namespaced_tool, rule_id, created_at);

CREATE INDEX IF NOT EXISTS idx_dry_run_hits_call_id
    ON dry_run_hits (call_id);
