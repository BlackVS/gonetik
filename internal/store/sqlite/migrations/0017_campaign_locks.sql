CREATE TABLE campaign_locks (
  campaign_id INTEGER PRIMARY KEY REFERENCES update_campaigns(id) ON DELETE CASCADE,
  owner TEXT NOT NULL,
  expires_at TEXT NOT NULL
);
