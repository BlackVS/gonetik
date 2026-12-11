CREATE TABLE backup_schedule_watch (
    device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    definition_id INTEGER NOT NULL REFERENCES job_definitions(id) ON DELETE CASCADE,
    fingerprint TEXT NOT NULL,
    anchor_at TEXT NOT NULL,
    PRIMARY KEY (device_id, definition_id)
);
ALTER TABLE backup_alerts ADD COLUMN due_at TEXT NOT NULL DEFAULT '';
