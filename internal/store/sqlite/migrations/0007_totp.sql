-- Second factor: TOTP seeds (sealed with the master key, like every other
-- secret at rest) and single-use recovery codes. totp_last_step is the
-- replay guard: a code's step must be newer than the last one accepted.
ALTER TABLE users ADD COLUMN totp_seed_sealed BLOB;
ALTER TABLE users ADD COLUMN totp_confirmed INTEGER NOT NULL DEFAULT 0;
ALTER TABLE users ADD COLUMN totp_last_step INTEGER NOT NULL DEFAULT 0;

CREATE TABLE user_recovery_codes (
	user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
	code_hash  TEXT NOT NULL,   -- sha256 hex; the codes carry 80 bits of entropy
	created_at TEXT NOT NULL,
	PRIMARY KEY (user_id, code_hash)
);
