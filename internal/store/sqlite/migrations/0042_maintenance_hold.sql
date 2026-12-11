CREATE TABLE maintenance_hold (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    held INTEGER NOT NULL CHECK (held IN (0, 1)),
    updated_at TEXT NOT NULL,
    updated_by TEXT NOT NULL
);
INSERT INTO maintenance_hold VALUES (1, 0, strftime('%Y-%m-%dT%H:%M:%SZ', 'now'), 'migration');
