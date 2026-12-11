-- Host the request was forwarded to. Empty if it was never sent.
ALTER TABLE audit_events ADD COLUMN upstream TEXT NOT NULL DEFAULT '';
