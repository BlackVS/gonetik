CREATE TABLE certificate_attempts (
  id TEXT PRIMARY KEY NOT NULL CHECK(length(id)=32 AND id NOT GLOB '*[^0-9a-f]*'),
  device_id INTEGER REFERENCES devices(id) ON DELETE SET NULL,
  device_id_at_capture INTEGER NOT NULL CHECK(device_id_at_capture>0),
  device_instance_id TEXT NOT NULL,
  pinned_host_key TEXT NOT NULL,
  manifest_json TEXT NOT NULL CHECK(json_valid(manifest_json) AND length(manifest_json)<=1048576
    AND json_type(manifest_json)='array' AND json_array_length(manifest_json) BETWEEN 1 AND 64),
  state TEXT NOT NULL DEFAULT 'running' CHECK(state IN ('running','captured','incomplete')),
  created_at TEXT NOT NULL,
  finished_at TEXT,
  CHECK((state='running' AND finished_at IS NULL) OR (state<>'running' AND finished_at IS NOT NULL))
);
CREATE TABLE certificate_attempt_items (
  attempt_id TEXT NOT NULL REFERENCES certificate_attempts(id),
  position INTEGER NOT NULL CHECK(position BETWEEN 0 AND 63),
  operation_id TEXT NOT NULL UNIQUE REFERENCES certificate_captures(operation_id),
  PRIMARY KEY(attempt_id,position)
);
CREATE TRIGGER certificate_attempt_immutable BEFORE UPDATE ON certificate_attempts
WHEN NEW.id<>OLD.id OR NEW.device_id_at_capture<>OLD.device_id_at_capture
 OR NEW.device_instance_id<>OLD.device_instance_id OR NEW.pinned_host_key<>OLD.pinned_host_key
 OR NEW.manifest_json<>OLD.manifest_json OR NEW.created_at<>OLD.created_at
 OR (NEW.device_id IS NOT OLD.device_id AND NEW.device_id IS NOT NULL)
 OR (OLD.state<>'running' AND (NEW.state<>OLD.state OR NEW.finished_at IS NOT OLD.finished_at))
BEGIN SELECT RAISE(ABORT,'immutable certificate attempt'); END;
CREATE TRIGGER certificate_attempt_link_running BEFORE INSERT ON certificate_attempt_items
WHEN NOT EXISTS(SELECT 1 FROM certificate_attempts a, certificate_captures c
 WHERE a.id=NEW.attempt_id AND a.state='running' AND NEW.position<json_array_length(a.manifest_json)
 AND c.operation_id=NEW.operation_id AND c.state='prepared')
BEGIN SELECT RAISE(ABORT,'certificate attempt is not running or capture not prepared'); END;
CREATE TRIGGER certificate_attempt_link_immutable BEFORE UPDATE ON certificate_attempt_items
BEGIN SELECT RAISE(ABORT,'immutable certificate attempt link'); END;
CREATE TRIGGER certificate_attempt_link_retained BEFORE DELETE ON certificate_attempt_items
BEGIN SELECT RAISE(ABORT,'certificate attempt link must be retained'); END;
CREATE TRIGGER certificate_attempt_retained BEFORE DELETE ON certificate_attempts
BEGIN SELECT RAISE(ABORT,'certificate attempt must be retained'); END;
CREATE TRIGGER certificate_attempt_requires_publication BEFORE UPDATE OF state ON certificate_attempts
WHEN NEW.state='captured' AND (SELECT count(*) FROM certificate_attempt_items i
 JOIN certificate_backups b ON b.operation_id=i.operation_id
 JOIN certificate_captures c ON c.operation_id=b.operation_id AND c.state='published'
 WHERE i.attempt_id=NEW.id)<>json_array_length(NEW.manifest_json)
BEGIN SELECT RAISE(ABORT,'certificate attempt is incomplete'); END;
CREATE TRIGGER certificate_publication_attempt_running BEFORE INSERT ON certificate_backups
WHEN EXISTS(SELECT 1 FROM certificate_attempt_items i JOIN certificate_attempts a ON a.id=i.attempt_id
 WHERE i.operation_id=NEW.operation_id AND a.state<>'running')
BEGIN SELECT RAISE(ABORT,'certificate attempt is not running'); END;
