-- Decoy credentials planted where an agent should not be reading.
-- Only hashes are stored: the values are shown once, at creation.
CREATE TABLE IF NOT EXISTS canaries (
    id          TEXT PRIMARY KEY,
    agent_id    TEXT NOT NULL,
    agent_name  TEXT NOT NULL,
    label       TEXT NOT NULL,  -- where it was planted
    key_hash    TEXT NOT NULL,
    secret_hash TEXT NOT NULL,
    created_at  TEXT NOT NULL
);
