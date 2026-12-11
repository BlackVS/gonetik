ALTER TABLE config_snapshots ADD COLUMN protected INTEGER NOT NULL DEFAULT 0 CHECK(protected IN (0,1));
ALTER TABLE binary_backups ADD COLUMN protected INTEGER NOT NULL DEFAULT 0 CHECK(protected IN (0,1));
ALTER TABLE job_runs ADD COLUMN protect_backup INTEGER NOT NULL DEFAULT 0 CHECK(protect_backup IN (0,1));
