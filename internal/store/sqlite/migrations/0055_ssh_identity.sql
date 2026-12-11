-- One untrusted observation per device; never an alternative trusted key.
CREATE TABLE ssh_identity_changes (
  device_id INTEGER PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
  token TEXT NOT NULL,
  old_key TEXT NOT NULL,
  new_key TEXT NOT NULL,
  observed_at TEXT NOT NULL
);
CREATE TRIGGER ssh_identity_endpoint_changed AFTER UPDATE OF address,port,driver ON devices
WHEN OLD.address<>NEW.address OR OLD.port<>NEW.port OR OLD.driver<>NEW.driver
BEGIN DELETE FROM ssh_identity_changes WHERE device_id=NEW.id; END;
CREATE TRIGGER ssh_identity_pin_changed AFTER UPDATE ON known_hosts
BEGIN DELETE FROM ssh_identity_changes WHERE device_id=NEW.device_id; END;
CREATE TRIGGER ssh_identity_pin_deleted AFTER DELETE ON known_hosts
BEGIN DELETE FROM ssh_identity_changes WHERE device_id=OLD.device_id; END;
