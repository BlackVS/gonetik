-- Lifecycle enhancements: per-device update-check results, campaign firmware
-- upgrades, and job retry scheduling.

ALTER TABLE devices ADD COLUMN latest_version TEXT NOT NULL DEFAULT '';
ALTER TABLE devices ADD COLUMN update_available INTEGER NOT NULL DEFAULT 0;
ALTER TABLE devices ADD COLUMN update_checked_at TEXT;

ALTER TABLE update_campaigns ADD COLUMN upgrade_firmware INTEGER NOT NULL DEFAULT 0;

-- NULL = eligible immediately; a future timestamp defers a retried run.
ALTER TABLE job_runs ADD COLUMN next_attempt_at TEXT;
