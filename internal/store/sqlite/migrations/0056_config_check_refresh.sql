ALTER TABLE update_campaigns ADD COLUMN check_config_after_update INTEGER NOT NULL DEFAULT 0;
ALTER TABLE update_campaign_devices ADD COLUMN config_refresh_state TEXT NOT NULL DEFAULT '';
ALTER TABLE update_campaign_devices ADD COLUMN config_refresh_error TEXT NOT NULL DEFAULT '';
CREATE TABLE config_check_attempts (
 device_id INTEGER PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
 attempted_at TEXT NOT NULL,
 message TEXT NOT NULL CHECK(length(message)<=2048)
);
DROP TRIGGER config_checks_failed_run;
CREATE TRIGGER config_checks_failed_run AFTER UPDATE OF state ON job_runs
WHEN NEW.kind IN ('config_audit','config_backup') AND NEW.state='failed'
BEGIN
 UPDATE config_checks SET complete=0 WHERE device_id=NEW.device_id AND run_id<=NEW.id;
 INSERT INTO config_check_attempts(device_id,attempted_at,message)
 SELECT NEW.device_id,NEW.finished_at,'The latest configuration collection or check failed. See run history.'
 WHERE NEW.device_id IS NOT NULL AND NEW.finished_at IS NOT NULL
 ON CONFLICT(device_id) DO UPDATE SET attempted_at=excluded.attempted_at,message=excluded.message
 WHERE julianday(excluded.attempted_at)>=julianday(config_check_attempts.attempted_at);
END;

-- Successful collections can share one clock tick. Keep their order durable.
ALTER TABLE config_snapshots ADD COLUMN collection_sequence INTEGER NOT NULL DEFAULT 0;
CREATE TRIGGER config_collection_insert AFTER INSERT ON config_snapshots
BEGIN UPDATE config_snapshots SET collection_sequence=(SELECT COALESCE(MAX(collection_sequence),0)+1 FROM config_snapshots WHERE device_id=NEW.device_id) WHERE id=NEW.id; END;
CREATE TRIGGER config_collection_checked AFTER UPDATE OF checked_at ON config_snapshots
BEGIN UPDATE config_snapshots SET collection_sequence=(SELECT COALESCE(MAX(collection_sequence),0)+1 FROM config_snapshots WHERE device_id=NEW.device_id) WHERE id=NEW.id; END;
