CREATE TABLE notification_settings (
 id INTEGER PRIMARY KEY CHECK(id=1),
 revision INTEGER NOT NULL,
 sealed BLOB NOT NULL
);
