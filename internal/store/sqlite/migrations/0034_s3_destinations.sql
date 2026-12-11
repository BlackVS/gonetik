CREATE TABLE s3_destinations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    revision INTEGER NOT NULL CHECK (revision > 0),
    sealed BLOB NOT NULL
);
