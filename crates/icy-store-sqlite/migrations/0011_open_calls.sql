-- Calls that may change something, from just before they are sent until their answer arrives.
-- A row left behind means the call may or may not have happened. (0006 to 0010 are used by the
-- public repository.)

CREATE TABLE IF NOT EXISTS open_calls (
    agent_id        TEXT    NOT NULL,
    namespaced_tool TEXT    NOT NULL,
    args_sha256     TEXT    NOT NULL,
    sent_at_ms      INTEGER NOT NULL,
    PRIMARY KEY (agent_id, namespaced_tool, args_sha256)
);
