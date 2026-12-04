-- Audit events table: append-only log
CREATE TABLE IF NOT EXISTS audit_events (
    id                 TEXT PRIMARY KEY,
    trace_id           TEXT NOT NULL,
    timestamp          TEXT NOT NULL DEFAULT (datetime('now')),
    principal_type     TEXT NOT NULL,
    principal_id       TEXT NOT NULL,
    endpoint           TEXT NOT NULL,
    method             TEXT NOT NULL DEFAULT 'POST',
    model              TEXT NOT NULL DEFAULT '',
    decision           TEXT NOT NULL,  -- 'allow', 'deny', 'redact', 'require_approval'
    detections_summary TEXT NOT NULL DEFAULT '',
    policy_trace       TEXT NOT NULL DEFAULT '[]',  -- JSON array
    prompt_hash        TEXT NOT NULL DEFAULT '',
    prompt_text        TEXT,     -- NULL unless full logging
    response_hash      TEXT NOT NULL DEFAULT '',
    response_text      TEXT,     -- NULL unless full logging
    created_at         TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE INDEX IF NOT EXISTS idx_audit_timestamp ON audit_events(timestamp);
CREATE INDEX IF NOT EXISTS idx_audit_principal ON audit_events(principal_id);
CREATE INDEX IF NOT EXISTS idx_audit_decision ON audit_events(decision);
CREATE INDEX IF NOT EXISTS idx_audit_trace ON audit_events(trace_id);
