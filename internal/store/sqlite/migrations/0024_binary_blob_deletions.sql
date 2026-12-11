CREATE TABLE binary_blob_deletions (
    blob_id TEXT PRIMARY KEY NOT NULL
);

CREATE INDEX idx_binbackups_blob ON binary_backups(blob_id);
