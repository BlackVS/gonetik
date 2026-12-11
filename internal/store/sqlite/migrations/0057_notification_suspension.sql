CREATE TABLE notification_channel_state (
 channel TEXT PRIMARY KEY CHECK(channel IN ('email','telegram','webhook')),
 suspended INTEGER NOT NULL CHECK(suspended IN (0,1)),
 cutoff_alert_id INTEGER NOT NULL DEFAULT 0,
 changed_at TEXT NOT NULL
);
