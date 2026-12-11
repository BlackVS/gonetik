CREATE TABLE security_feed_state (
    source TEXT PRIMARY KEY,
    attempted_at TEXT NOT NULL DEFAULT '',
    fetched_at TEXT NOT NULL DEFAULT '',
    last_error TEXT NOT NULL DEFAULT '',
    snapshot BLOB,
    lease_token TEXT NOT NULL DEFAULT '',
    lease_until TEXT NOT NULL DEFAULT ''
);

CREATE TABLE security_refresh_lock (
    id INTEGER PRIMARY KEY CHECK(id=1),
    lease_token TEXT NOT NULL,
    lease_until TEXT NOT NULL
);

CREATE TABLE security_device_checks (
    device_id INTEGER PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
    version TEXT NOT NULL,
    checked_at TEXT NOT NULL,
    affected INTEGER NOT NULL,
    unassessed INTEGER NOT NULL,
    sources_healthy INTEGER NOT NULL,
    report BLOB NOT NULL
);

CREATE TABLE security_deliveries (
    device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    destination TEXT NOT NULL,
    delivered_fingerprint TEXT NOT NULL DEFAULT '',
    pending_fingerprint TEXT NOT NULL DEFAULT '',
    lease_token TEXT NOT NULL DEFAULT '',
    lease_until TEXT NOT NULL DEFAULT '',
    PRIMARY KEY(device_id, destination)
);
