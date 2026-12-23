-- One row for each held action the owner can answer later. The answer, and the single use of a
-- yes, are each written once.

CREATE TABLE IF NOT EXISTS held_actions (
    stage_id        TEXT PRIMARY KEY NOT NULL REFERENCES staged_actions (stage_id),
    request_json    TEXT NOT NULL,
    created_at      TEXT NOT NULL,
    expires_at      TEXT NOT NULL,
    approved        INTEGER CHECK (approved IN (0, 1)),
    decided_by      TEXT,
    auth_strength   TEXT,
    decided_at      TEXT,
    pass_expires_at TEXT,
    used_at         TEXT,
    used_call_id    TEXT UNIQUE,
    CHECK ((approved IS NULL) = (decided_by IS NULL)),
    CHECK ((approved IS 1) = (pass_expires_at IS NOT NULL)),
    CHECK ((used_at IS NULL) = (used_call_id IS NULL)),
    CHECK (used_at IS NULL OR approved IS 1)
);
CREATE INDEX IF NOT EXISTS idx_held_actions_created_at ON held_actions (created_at);

CREATE TRIGGER IF NOT EXISTS trg_held_actions_answer_once
BEFORE UPDATE ON held_actions
WHEN OLD.approved IS NOT NULL
    AND (NEW.approved IS NOT OLD.approved
        OR NEW.decided_by IS NOT OLD.decided_by
        OR NEW.pass_expires_at IS NOT OLD.pass_expires_at)
BEGIN
    SELECT RAISE(ABORT, 'a held action is answered once');
END;

CREATE TRIGGER IF NOT EXISTS trg_held_actions_use_once
BEFORE UPDATE ON held_actions
WHEN OLD.used_at IS NOT NULL
BEGIN
    SELECT RAISE(ABORT, 'a pass is used once');
END;
