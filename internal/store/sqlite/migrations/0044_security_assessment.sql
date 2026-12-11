ALTER TABLE security_device_checks ADD COLUMN conflicts INTEGER NOT NULL DEFAULT 1;
ALTER TABLE security_deliveries ADD COLUMN delivered_evidence TEXT NOT NULL DEFAULT '';
ALTER TABLE security_deliveries ADD COLUMN pending_evidence TEXT NOT NULL DEFAULT '';
