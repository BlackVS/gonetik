CREATE TABLE backup_alert_state (
    device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    definition_id INTEGER NOT NULL REFERENCES job_definitions(id) ON DELETE CASCADE,
    failed INTEGER NOT NULL DEFAULT 0,
    last_success TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (device_id, definition_id)
);

CREATE TABLE backup_alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id TEXT NOT NULL UNIQUE,
    device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    definition_id INTEGER NOT NULL REFERENCES job_definitions(id) ON DELETE CASCADE,
    run_id INTEGER NOT NULL,
    event_type TEXT NOT NULL,
    backup_type TEXT NOT NULL,
    device_name TEXT NOT NULL,
    created_at TEXT NOT NULL,
    last_success TEXT NOT NULL,
    reason TEXT NOT NULL,
    delivery_state TEXT NOT NULL DEFAULT 'pending',
    attempts INTEGER NOT NULL DEFAULT 0,
    next_attempt_at TEXT NOT NULL,
    lease_owner TEXT NOT NULL DEFAULT '',
    lease_until TEXT NOT NULL DEFAULT '',
    delivery_error TEXT NOT NULL DEFAULT ''
);
CREATE INDEX idx_backup_alerts_delivery ON backup_alerts(delivery_state, next_attempt_at);
