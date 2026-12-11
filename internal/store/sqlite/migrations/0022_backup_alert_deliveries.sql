ALTER TABLE backup_alerts ADD COLUMN routed INTEGER NOT NULL DEFAULT 0;

CREATE TABLE backup_alert_deliveries (
    alert_id INTEGER NOT NULL REFERENCES backup_alerts(id) ON DELETE CASCADE,
    destination TEXT NOT NULL,
    delivery_state TEXT NOT NULL DEFAULT 'pending',
    attempts INTEGER NOT NULL DEFAULT 0,
    next_attempt_at TEXT NOT NULL,
    lease_owner TEXT NOT NULL DEFAULT '',
    lease_until TEXT NOT NULL DEFAULT '',
    delivery_error TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (alert_id, destination)
);
CREATE INDEX idx_backup_alert_deliveries_destination
    ON backup_alert_deliveries(destination, delivery_state, alert_id);
CREATE INDEX idx_backup_alerts_routing ON backup_alerts(routed, id);

INSERT INTO backup_alert_deliveries
    (alert_id, destination, delivery_state, attempts, next_attempt_at, lease_owner, lease_until, delivery_error)
SELECT id, 'webhook', delivery_state, attempts, next_attempt_at, lease_owner, lease_until, delivery_error
FROM backup_alerts;
UPDATE backup_alerts SET routed = 1;
