ALTER TABLE update_campaigns ADD COLUMN transition_from_channel TEXT NOT NULL DEFAULT '';
ALTER TABLE update_campaigns ADD COLUMN transition_from_version TEXT NOT NULL DEFAULT '';
