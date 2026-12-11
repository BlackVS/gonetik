CREATE TABLE instance_signing_key (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    sealed_seed BLOB NOT NULL,
    created_at TEXT NOT NULL
);
