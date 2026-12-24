-- The id an agent gave a call. Written before anything else happens to the call, so an id is never
-- used for a second one.

CREATE TABLE IF NOT EXISTS call_requests (
    agent_id       TEXT NOT NULL,
    request_id     TEXT NOT NULL,
    call_id        TEXT NOT NULL UNIQUE,
    request_sha256 TEXT NOT NULL,
    created_at     TEXT NOT NULL,
    PRIMARY KEY (agent_id, request_id)
) WITHOUT ROWID;
