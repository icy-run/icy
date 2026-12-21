-- Durable rowid checkpoints for out-of-band OTLP / SIEM audit_log exporters.

CREATE TABLE IF NOT EXISTS telemetry_cursors (
    sink_name        TEXT    PRIMARY KEY,
    last_audit_rowid INTEGER NOT NULL DEFAULT 0 CHECK (last_audit_rowid >= 0),
    updated_at       TEXT    NOT NULL
);
