ALTER TABLE s3_monitoring ADD COLUMN alerts INTEGER NOT NULL DEFAULT 0;
ALTER TABLE s3_monitoring ADD COLUMN certificate_expires INTEGER NOT NULL DEFAULT 0;
UPDATE s3_monitoring SET certificate_expires=COALESCE(
    CAST(strftime('%s',json_extract(latest,'$.certificate_expires_at')) AS INTEGER),
    CAST(strftime('%s',json_extract(last_success,'$.certificate_expires_at')) AS INTEGER),0);


CREATE TABLE s3_incidents (
    destination_id INTEGER NOT NULL REFERENCES s3_destinations(id) ON DELETE CASCADE,
    recipient TEXT NOT NULL,
    category TEXT NOT NULL,
    state TEXT NOT NULL,
    PRIMARY KEY(destination_id, recipient, category)
);
CREATE TABLE s3_alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    destination_id INTEGER NOT NULL REFERENCES s3_destinations(id) ON DELETE CASCADE,
    revision INTEGER NOT NULL,
    generation INTEGER NOT NULL,
    recipient TEXT NOT NULL,
    category TEXT NOT NULL,
    state TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    delivery_state TEXT NOT NULL DEFAULT 'pending',
    attempts INTEGER NOT NULL DEFAULT 0,
    next_at INTEGER NOT NULL,
    lease_owner TEXT NOT NULL DEFAULT '',
    lease_until INTEGER NOT NULL DEFAULT 0,
    detail TEXT NOT NULL DEFAULT ''
);
CREATE INDEX s3_alert_due ON s3_alerts(recipient, delivery_state, next_at);
