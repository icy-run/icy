-- What happened to each forwarded call, separate from what icy decided about it.
--
-- `started` is written BEFORE a call is sent to a tool server, so a call never runs without a
-- durable record. The matching result is appended afterwards. A `started` row with no result
-- means icy stopped before it heard back, so the effect is unknown.

CREATE TABLE IF NOT EXISTS call_outcomes (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    call_id       TEXT    NOT NULL,
    phase         TEXT    NOT NULL CHECK (phase IN ('started', 'result')),
    outcome       TEXT    CHECK (outcome IN ('succeeded', 'failed', 'unknown')),
    policy_sha256 TEXT    CHECK (policy_sha256 IS NULL OR length(policy_sha256) = 64),
    detail        TEXT,
    created_at    TEXT    NOT NULL,
    CHECK ((phase = 'started' AND outcome IS NULL AND policy_sha256 IS NOT NULL)
        OR (phase = 'result' AND outcome IS NOT NULL)),
    UNIQUE (call_id, phase)
);

CREATE TRIGGER IF NOT EXISTS trg_call_outcomes_no_update
BEFORE UPDATE ON call_outcomes
BEGIN
    SELECT RAISE(ABORT, 'call_outcomes is append-only');
END;

CREATE TRIGGER IF NOT EXISTS trg_call_outcomes_no_delete
BEFORE DELETE ON call_outcomes
BEGIN
    SELECT RAISE(ABORT, 'call_outcomes is append-only');
END;

CREATE TRIGGER IF NOT EXISTS trg_call_outcomes_result_needs_start
BEFORE INSERT ON call_outcomes
WHEN NEW.phase = 'result'
    AND NOT EXISTS (SELECT 1 FROM call_outcomes WHERE call_id = NEW.call_id AND phase = 'started')
BEGIN
    SELECT RAISE(ABORT, 'call_outcomes result has no started row');
END;
