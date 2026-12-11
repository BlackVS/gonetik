CREATE TABLE s3_monitoring (
    destination_id INTEGER PRIMARY KEY REFERENCES s3_destinations(id) ON DELETE CASCADE,
    enabled INTEGER NOT NULL DEFAULT 0 CHECK (enabled IN (0,1)),
    generation INTEGER NOT NULL DEFAULT 1,
    next_at INTEGER NOT NULL DEFAULT 0,
    lease_token TEXT NOT NULL DEFAULT '',
    lease_until INTEGER NOT NULL DEFAULT 0,
    latest BLOB,
    last_success BLOB,
    attempts INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX s3_monitoring_due ON s3_monitoring(enabled,next_at);
