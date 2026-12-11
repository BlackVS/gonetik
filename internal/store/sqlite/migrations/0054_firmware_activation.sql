ALTER TABLE update_campaign_devices ADD COLUMN firmware_target TEXT NOT NULL DEFAULT '';
ALTER TABLE update_campaign_devices ADD COLUMN firmware_staged INTEGER NOT NULL DEFAULT 0;
ALTER TABLE update_campaigns ADD COLUMN manual_firmware_reboot INTEGER NOT NULL DEFAULT 0;
