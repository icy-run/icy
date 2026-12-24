-- Which sessions each agent has used, so a new session starts with the labels of the earlier ones.

CREATE TABLE IF NOT EXISTS agent_sessions (
    agent_key  TEXT NOT NULL,
    session_id TEXT NOT NULL,
    PRIMARY KEY (agent_key, session_id)
) WITHOUT ROWID;
