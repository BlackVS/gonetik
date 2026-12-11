-- Drafts are intentionally separate from the effective legacy cleanup policy.
CREATE TABLE retention_draft (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  revision INTEGER NOT NULL CHECK (revision > 0),
  keep_last INTEGER NOT NULL CHECK (keep_last >= 0),
  weekly INTEGER NOT NULL CHECK (weekly >= 0),
  monthly INTEGER NOT NULL CHECK (monthly >= 0),
  yearly INTEGER NOT NULL CHECK (yearly >= 0),
  timezone TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  updated_by TEXT NOT NULL
);
