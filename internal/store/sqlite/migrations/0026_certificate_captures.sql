CREATE TABLE certificate_captures (
  operation_id TEXT PRIMARY KEY NOT NULL CHECK(length(operation_id)=32 AND operation_id NOT GLOB '*[^0-9a-f]*'),
  device_id INTEGER REFERENCES devices(id) ON DELETE SET NULL,
  device_id_at_capture INTEGER NOT NULL CHECK(device_id_at_capture>0),
  device_instance_id TEXT NOT NULL CHECK(length(device_instance_id)=32 AND device_instance_id NOT GLOB '*[^0-9a-f]*'),
  blob_id TEXT NOT NULL UNIQUE CHECK(blob_id=operation_id),
  selected_sha256 BLOB NOT NULL CHECK(length(selected_sha256)=32),
  mode INTEGER NOT NULL CHECK(mode IN (1,2)),
  allow_private_ca INTEGER NOT NULL CHECK(allow_private_ca IN (0,1) AND (mode=2 OR allow_private_ca=0)),
  source_json TEXT NOT NULL CHECK(json_valid(source_json)),
  requirements_json TEXT NOT NULL CHECK(json_valid(requirements_json)),
  password_sealed BLOB,
  state TEXT NOT NULL DEFAULT 'prepared' CHECK(state IN ('prepared','verified','published','failed')),
  report_json TEXT CHECK(report_json IS NULL OR json_valid(report_json)),
  verified_at TEXT,
  failure_stage TEXT NOT NULL DEFAULT '' CHECK(failure_stage IN ('','capture','verify','publication','interrupted')),
  revision INTEGER NOT NULL DEFAULT 1 CHECK(revision>0),
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  CHECK((mode=1 AND password_sealed IS NULL) OR (mode=2 AND password_sealed IS NOT NULL AND length(password_sealed)>28)),
  CHECK((state IN ('verified','published') AND report_json IS NOT NULL AND verified_at IS NOT NULL) OR state IN ('prepared','failed')),
  CHECK(state<>'prepared' OR (report_json IS NULL AND verified_at IS NULL)),
  CHECK((state='failed' AND failure_stage<>'') OR (state<>'failed' AND failure_stage=''))
);

CREATE TABLE certificate_capture_files (
  operation_id TEXT NOT NULL REFERENCES certificate_captures(operation_id),
  role TEXT NOT NULL CHECK(role IN ('probe','artifact')),
  name TEXT NOT NULL UNIQUE,
  router_id TEXT,
  size_bytes INTEGER,
  sha256 BLOB,
  cleanup_state TEXT NOT NULL DEFAULT 'pending' CHECK(cleanup_state IN ('pending','removed','absent','ownership_changed')),
  revision INTEGER NOT NULL DEFAULT 1 CHECK(revision>0),
  observed_at TEXT,
  updated_at TEXT NOT NULL,
  PRIMARY KEY(operation_id,role),
  CHECK((router_id IS NULL AND size_bytes IS NULL AND sha256 IS NULL AND observed_at IS NULL) OR
        (router_id IS NOT NULL AND length(router_id)>0 AND size_bytes IS NOT NULL AND size_bytes BETWEEN 1 AND 4194304 AND sha256 IS NOT NULL AND length(sha256)=32 AND observed_at IS NOT NULL)),
  CHECK(cleanup_state<>'removed' OR router_id IS NOT NULL)
);

-- Immutable capture rows hold the normalized binding/source/report snapshot.
-- The future publisher owns the encrypted-blob commit before inserting here.
CREATE TABLE certificate_backups (
  operation_id TEXT PRIMARY KEY NOT NULL REFERENCES certificate_captures(operation_id),
  published_at TEXT NOT NULL
);
CREATE TABLE certificate_blob_deletions (
  blob_id TEXT PRIMARY KEY NOT NULL REFERENCES certificate_captures(blob_id),
  queued_at TEXT NOT NULL
);

CREATE TRIGGER certificate_capture_immutable BEFORE UPDATE ON certificate_captures
WHEN NEW.operation_id<>OLD.operation_id OR NEW.device_id_at_capture<>OLD.device_id_at_capture
  OR NEW.device_instance_id<>OLD.device_instance_id OR NEW.blob_id<>OLD.blob_id
  OR NEW.selected_sha256<>OLD.selected_sha256 OR NEW.mode<>OLD.mode
  OR NEW.allow_private_ca<>OLD.allow_private_ca OR NEW.source_json<>OLD.source_json
  OR NEW.requirements_json<>OLD.requirements_json OR NEW.created_at<>OLD.created_at
  OR (NEW.device_id IS NOT OLD.device_id AND NEW.device_id IS NOT NULL)
  OR (OLD.report_json IS NOT NULL AND (NEW.report_json IS NOT OLD.report_json OR NEW.verified_at IS NOT OLD.verified_at))
BEGIN SELECT RAISE(ABORT,'immutable certificate capture'); END;

CREATE TRIGGER certificate_capture_transition BEFORE UPDATE OF state ON certificate_captures
WHEN NOT (NEW.state=OLD.state OR (OLD.state='prepared' AND NEW.state IN ('verified','failed'))
  OR (OLD.state='verified' AND NEW.state IN ('published','failed')))
  OR (NEW.state='published' AND NOT EXISTS(SELECT 1 FROM certificate_backups WHERE operation_id=NEW.operation_id))
BEGIN SELECT RAISE(ABORT,'invalid certificate capture transition'); END;

CREATE TRIGGER certificate_file_identity BEFORE UPDATE ON certificate_capture_files
WHEN NEW.operation_id<>OLD.operation_id OR NEW.role<>OLD.role OR NEW.name<>OLD.name
  OR (OLD.router_id IS NOT NULL AND (NEW.router_id IS NOT OLD.router_id OR NEW.size_bytes IS NOT OLD.size_bytes
      OR NEW.sha256 IS NOT OLD.sha256 OR NEW.observed_at IS NOT OLD.observed_at))
  OR (OLD.cleanup_state<>'pending' AND NEW.cleanup_state<>OLD.cleanup_state)
BEGIN SELECT RAISE(ABORT,'immutable certificate file checkpoint'); END;

CREATE TRIGGER certificate_backup_requires_verified BEFORE INSERT ON certificate_backups
WHEN NOT EXISTS(SELECT 1 FROM certificate_captures WHERE operation_id=NEW.operation_id AND state='verified')
BEGIN SELECT RAISE(ABORT,'certificate capture is not verified'); END;
CREATE TRIGGER certificate_backup_published AFTER INSERT ON certificate_backups
BEGIN
  UPDATE certificate_captures SET state='published', revision=revision+1, updated_at=NEW.published_at
  WHERE operation_id=NEW.operation_id;
END;
