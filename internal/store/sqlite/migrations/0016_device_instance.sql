-- Numeric device IDs may be reused after deletion. Keep a separate identity
-- for approval checks, including inserts made by older clients of this schema.
ALTER TABLE devices ADD COLUMN instance_id TEXT NOT NULL DEFAULT '';
UPDATE devices SET instance_id = lower(hex(randomblob(16)));
CREATE TRIGGER devices_new_instance AFTER INSERT ON devices
BEGIN
  UPDATE devices SET instance_id = lower(hex(randomblob(16))) WHERE id = NEW.id;
END;
