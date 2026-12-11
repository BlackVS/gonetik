-- Selecting a policy is explicit; an absent row means legacy configuration.
CREATE TABLE retention_selection (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  revision INTEGER NOT NULL CHECK (revision > 0),
  mode TEXT NOT NULL CHECK (mode IN ('legacy', 'calendar')),
  draft_revision INTEGER NOT NULL CHECK (draft_revision >= 0),
  keep_last INTEGER NOT NULL CHECK (keep_last >= 0),
  weekly INTEGER NOT NULL CHECK (weekly >= 0),
  monthly INTEGER NOT NULL CHECK (monthly >= 0),
  yearly INTEGER NOT NULL CHECK (yearly >= 0),
  timezone TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  updated_by TEXT NOT NULL
);
