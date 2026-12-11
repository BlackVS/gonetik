ALTER TABLE update_campaigns ADD COLUMN firmware_target TEXT NOT NULL DEFAULT '';
ALTER TABLE update_campaign_devices ADD COLUMN firmware_version TEXT NOT NULL DEFAULT '';
ALTER TABLE update_campaign_devices ADD COLUMN last_stage TEXT NOT NULL DEFAULT '';
ALTER TABLE devices ADD COLUMN update_channel TEXT NOT NULL DEFAULT '';
ALTER TABLE devices ADD COLUMN firmware_current TEXT NOT NULL DEFAULT '';
ALTER TABLE devices ADD COLUMN firmware_available TEXT NOT NULL DEFAULT '';
