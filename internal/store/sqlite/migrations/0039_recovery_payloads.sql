CREATE TABLE recovery_catalog (
    operation_id TEXT PRIMARY KEY REFERENCES recovery_operations(id),
    format INTEGER NOT NULL CHECK(format IN (1,2)),
    metadata TEXT NOT NULL CHECK(length(metadata)<=16777216)
);
CREATE TABLE recovery_devices (
    id TEXT PRIMARY KEY CHECK(length(id)=32 AND id NOT GLOB '*[^0-9a-f]*'),
    operation_id TEXT NOT NULL REFERENCES recovery_operations(id),
    original_id INTEGER NOT NULL CHECK(original_id>0),
    instance_id TEXT NOT NULL CHECK(length(instance_id)=32 AND instance_id NOT GLOB '*[^0-9a-f]*'),
    metadata TEXT NOT NULL CHECK(length(metadata)<=65536),
    UNIQUE(operation_id,original_id,instance_id),
    UNIQUE(operation_id,id)
);
CREATE TABLE recovery_artifacts (
    id TEXT PRIMARY KEY CHECK(length(id)=32 AND id NOT GLOB '*[^0-9a-f]*'),
    operation_id TEXT NOT NULL REFERENCES recovery_operations(id),
    device_id TEXT NOT NULL,
    member TEXT NOT NULL CHECK(length(member) BETWEEN 1 AND 1024),
    kind TEXT NOT NULL CHECK(kind IN ('plain','sensitive','binary','certificate')),
    blob_id TEXT NOT NULL UNIQUE REFERENCES recovery_files(blob_id),
    metadata TEXT NOT NULL CHECK(length(metadata)<=1048576),
    FOREIGN KEY(operation_id,device_id) REFERENCES recovery_devices(operation_id,id),
    UNIQUE(operation_id,member)
);
CREATE INDEX recovery_artifact_owner ON recovery_artifacts(operation_id,id);
CREATE TABLE recovery_secrets (
    artifact_id TEXT NOT NULL REFERENCES recovery_artifacts(id),
    kind TEXT NOT NULL CHECK(kind IN ('binary-password','certificate-password')),
    sealed BLOB NOT NULL CHECK(length(sealed) BETWEEN 1 AND 8192),
    PRIMARY KEY(artifact_id,kind)
);
CREATE TABLE recovery_associations (
    recovery_device_id TEXT PRIMARY KEY REFERENCES recovery_devices(id),
    device_id INTEGER REFERENCES devices(id) ON DELETE SET NULL,
    instance_id TEXT NOT NULL,
    revision INTEGER NOT NULL DEFAULT 1 CHECK(revision>0),
    updated_at TEXT NOT NULL
);
CREATE TABLE recovery_sources (
    operation_id TEXT NOT NULL REFERENCES recovery_operations(id),
    source_digest TEXT NOT NULL,
    metadata TEXT NOT NULL CHECK(length(metadata)<=16384),
    PRIMARY KEY(operation_id,source_digest)
);
