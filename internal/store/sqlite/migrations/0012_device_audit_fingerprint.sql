-- A scheduled config-audit job (JobConfigAudit) notifies only when a device's
-- active findings CHANGE, never on every run — a standing finding must not nag.
-- That needs one bit of state per device: a digest of the findings as they were
-- at the last audit. Empty means clean or never audited. Existing rows default
-- to '', which reads as "no baseline yet" — the first scheduled audit that finds
-- something then notifies, exactly once.
ALTER TABLE devices ADD COLUMN audit_fingerprint TEXT NOT NULL DEFAULT '';
