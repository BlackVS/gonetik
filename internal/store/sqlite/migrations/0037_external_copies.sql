-- No cascading foreign keys: receipts and reconciliation ownership outlive
-- inventory and schedule deletion. Triggers guard unfinished operations.
CREATE TABLE external_copies (
    run_id INTEGER PRIMARY KEY,
    device_id INTEGER NOT NULL,
    definition_id INTEGER NOT NULL,
    destination_id INTEGER NOT NULL,
    operation_id TEXT NOT NULL UNIQUE,
    intent TEXT NOT NULL,
    phase TEXT NOT NULL DEFAULT 'awaiting_capture',
    attempts INTEGER NOT NULL DEFAULT 0,
    fence TEXT NOT NULL DEFAULT '',
    cancel_requested INTEGER NOT NULL DEFAULT 0,
    remote_started INTEGER NOT NULL DEFAULT 0,
    reservation INTEGER NOT NULL DEFAULT 0 CHECK(reservation >= 0),
    capture_receipt TEXT NOT NULL DEFAULT '',
    transfer_receipt TEXT NOT NULL DEFAULT '',
    failure TEXT NOT NULL DEFAULT '',
    closed INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX external_copy_destination ON external_copies(destination_id,closed);
CREATE INDEX external_copy_reserved ON external_copies(reservation) WHERE reservation>0;
CREATE TRIGGER external_copy_guard_destination BEFORE DELETE ON s3_destinations
WHEN EXISTS(SELECT 1 FROM external_copies WHERE destination_id=OLD.id AND closed=0)
BEGIN SELECT RAISE(ABORT,'destination has unfinished external copies'); END;
CREATE TRIGGER external_copy_guard_device BEFORE DELETE ON devices
WHEN EXISTS(SELECT 1 FROM external_copies WHERE device_id=OLD.id AND closed=0)
BEGIN SELECT RAISE(ABORT,'device has unfinished external copies'); END;
CREATE TRIGGER external_copy_guard_run BEFORE DELETE ON job_runs
WHEN EXISTS(SELECT 1 FROM external_copies WHERE run_id=OLD.id AND closed=0)
BEGIN SELECT RAISE(ABORT,'run has unfinished external copy ownership'); END;
