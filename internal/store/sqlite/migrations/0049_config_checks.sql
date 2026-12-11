-- Derived configuration assessments; no router configuration is stored here.
ALTER TABLE devices ADD COLUMN config_check_revision INTEGER NOT NULL DEFAULT 0;
CREATE TABLE config_checks (
 device_id INTEGER PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
 input_revision INTEGER NOT NULL,
 run_id INTEGER NOT NULL DEFAULT 0,
 rules_version INTEGER NOT NULL,
 checked_at TEXT NOT NULL,
 valid_until TEXT NOT NULL,
 complete INTEGER NOT NULL,
 high INTEGER NOT NULL,
 warnings INTEGER NOT NULL,
 acknowledged INTEGER NOT NULL,
 report BLOB NOT NULL CHECK(length(report) <= 4194304)
);
CREATE TRIGGER config_checks_inventory AFTER UPDATE OF name, board, os_version ON devices
WHEN OLD.name IS NOT NEW.name OR OLD.board IS NOT NEW.board OR OLD.os_version IS NOT NEW.os_version
BEGIN UPDATE devices SET config_check_revision=config_check_revision+1 WHERE id=NEW.id; END;
CREATE TRIGGER config_checks_snap_insert AFTER INSERT ON config_snapshots
BEGIN UPDATE devices SET config_check_revision=config_check_revision+1 WHERE id IN (NEW.device_id); END;
CREATE TRIGGER config_checks_ack_insert AFTER INSERT ON declared_facts
BEGIN UPDATE devices SET config_check_revision=config_check_revision+1 WHERE (NEW.scope='device' AND NEW.kind='audit-ack' AND name=NEW.subject); END;
CREATE TRIGGER config_checks_snap_update AFTER UPDATE ON config_snapshots
BEGIN UPDATE devices SET config_check_revision=config_check_revision+1 WHERE id IN (OLD.device_id,NEW.device_id); END;
CREATE TRIGGER config_checks_ack_update AFTER UPDATE ON declared_facts
BEGIN UPDATE devices SET config_check_revision=config_check_revision+1 WHERE (OLD.scope='device' AND OLD.kind='audit-ack' AND name=OLD.subject) OR (NEW.scope='device' AND NEW.kind='audit-ack' AND name=NEW.subject); END;
CREATE TRIGGER config_checks_snap_delete AFTER DELETE ON config_snapshots
BEGIN UPDATE devices SET config_check_revision=config_check_revision+1 WHERE id IN (OLD.device_id); END;
CREATE TRIGGER config_checks_ack_delete AFTER DELETE ON declared_facts
BEGIN UPDATE devices SET config_check_revision=config_check_revision+1 WHERE (OLD.scope='device' AND OLD.kind='audit-ack' AND name=OLD.subject); END;

-- A failed newer audit must not leave an old successful assessment current.
-- Keep its report for historical display; older runs cannot invalidate a newer result.
CREATE TRIGGER config_checks_failed_run AFTER UPDATE OF state ON job_runs
WHEN NEW.kind='config_audit' AND NEW.state='failed'
BEGIN UPDATE config_checks SET complete=0 WHERE device_id=NEW.device_id AND run_id<=NEW.id; END;
