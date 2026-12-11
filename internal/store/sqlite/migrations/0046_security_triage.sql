ALTER TABLE security_device_checks ADD COLUMN unavailable INTEGER NOT NULL DEFAULT 0;
ALTER TABLE security_device_checks ADD COLUMN triage_version INTEGER NOT NULL DEFAULT 0;
