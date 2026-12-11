ALTER TABLE config_snapshots ADD COLUMN checked_at TEXT NOT NULL DEFAULT '';
UPDATE config_snapshots SET checked_at = taken_at;
