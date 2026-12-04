-- Approval requests table
CREATE TABLE IF NOT EXISTS approval_requests (
    id              TEXT PRIMARY KEY,
    principal_type  TEXT NOT NULL,  -- 'user' or 'agent'
    principal_id    TEXT NOT NULL,
    request_type    TEXT NOT NULL,  -- 'chat_completion' or 'tool_execute'
    request_summary TEXT NOT NULL,
    policy_rule_id  TEXT NOT NULL,
    status          TEXT NOT NULL DEFAULT 'pending', -- 'pending', 'approved', 'denied'
    approver_id     TEXT,
    decided_at      TEXT,
    created_at      TEXT NOT NULL DEFAULT (datetime('now')),
    request_body    TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_approvals_status ON approval_requests(status);
CREATE INDEX IF NOT EXISTS idx_approvals_created ON approval_requests(created_at);
