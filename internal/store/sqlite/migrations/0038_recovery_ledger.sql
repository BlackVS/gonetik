-- This ledger exposes no importer or artifact reads. Reservations outlive
-- cleanup so an interrupted filesystem operation cannot lead to ID reuse.
CREATE TABLE recovery_namespace (
    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
    id TEXT NOT NULL CHECK(length(id)=32 AND id NOT GLOB '*[^0-9a-f]*')
);
INSERT INTO recovery_namespace VALUES(1,lower(hex(randomblob(16))));

CREATE TABLE recovery_operations (
    id TEXT PRIMARY KEY CHECK(length(id)=32 AND id NOT GLOB '*[^0-9a-f]*'),
    revision INTEGER NOT NULL DEFAULT 1 CHECK(revision>0),
    state TEXT NOT NULL DEFAULT 'preparing' CHECK(state IN
        ('preparing','prepared','committed','cleaning','deleting','failed','cancelled','deleted')),
    protected INTEGER NOT NULL DEFAULT 1 CHECK(protected IN (0,1)),
    intent_digest TEXT CHECK(intent_digest IS NULL OR (length(intent_digest)=64 AND intent_digest NOT GLOB '*[^0-9a-f]*')),
    generation INTEGER CHECK(generation IS NULL OR generation>0),
    archive_digest TEXT CHECK(archive_digest IS NULL OR (length(archive_digest)=64 AND archive_digest NOT GLOB '*[^0-9a-f]*')),
    archive_bytes INTEGER CHECK(archive_bytes IS NULL OR archive_bytes BETWEEN 1 AND 9663676416),
    preview_digest TEXT CHECK(preview_digest IS NULL OR (length(preview_digest)=64 AND preview_digest NOT GLOB '*[^0-9a-f]*')),
    cleanup_outcome TEXT NOT NULL DEFAULT '' CHECK(cleanup_outcome IN ('','failed','cancelled','deleted')),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(intent_digest,generation),
    CHECK((intent_digest IS NULL AND generation IS NULL AND archive_digest IS NULL AND archive_bytes IS NULL AND preview_digest IS NULL)
       OR (intent_digest IS NOT NULL AND generation IS NOT NULL AND archive_digest IS NOT NULL AND archive_bytes IS NOT NULL AND preview_digest IS NOT NULL)),
    CHECK(state NOT IN ('prepared','committed','deleting','deleted') OR intent_digest IS NOT NULL)
);
CREATE UNIQUE INDEX recovery_active_intent ON recovery_operations(intent_digest)
    WHERE state IN ('prepared','committed','deleting');
CREATE INDEX recovery_visibility ON recovery_operations(state,id);

CREATE TABLE recovery_files (
    blob_id TEXT PRIMARY KEY CHECK(length(blob_id)=32 AND blob_id NOT GLOB '*[^0-9a-f]*'),
    operation_id TEXT NOT NULL REFERENCES recovery_operations(id),
    state TEXT NOT NULL DEFAULT 'reserved' CHECK(state IN ('reserved','staged','removed')),
    bytes INTEGER CHECK(bytes IS NULL OR bytes BETWEEN 0 AND 268435456),
    sha256 TEXT CHECK(sha256 IS NULL OR (length(sha256)=64 AND sha256 NOT GLOB '*[^0-9a-f]*')),
    CHECK((bytes IS NULL AND sha256 IS NULL) OR (bytes IS NOT NULL AND sha256 IS NOT NULL)),
    CHECK(state<>'staged' OR sha256 IS NOT NULL)
);
CREATE INDEX recovery_file_owner ON recovery_files(operation_id,blob_id);
CREATE TRIGGER recovery_operation_no_delete BEFORE DELETE ON recovery_operations
BEGIN SELECT RAISE(ABORT,'recovery tombstones must be retained'); END;
CREATE TRIGGER recovery_file_no_delete BEFORE DELETE ON recovery_files
BEGIN SELECT RAISE(ABORT,'recovery reservations must be retained'); END;
CREATE TRIGGER recovery_file_identity BEFORE UPDATE OF blob_id,operation_id ON recovery_files
BEGIN SELECT RAISE(ABORT,'recovery ownership is immutable'); END;
