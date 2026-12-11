-- Passkeys (WebAuthn). user_handle is the opaque WebAuthn user id: never the
-- username, so a credential cannot be correlated to an account name by
-- anything but this server.
ALTER TABLE users ADD COLUMN user_handle BLOB;
UPDATE users SET user_handle = randomblob(16) WHERE user_handle IS NULL;

CREATE TABLE webauthn_credentials (
	id               INTEGER PRIMARY KEY,
	user_id          INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
	nickname         TEXT NOT NULL DEFAULT '',
	credential_id    BLOB NOT NULL UNIQUE,
	public_key       BLOB NOT NULL,          -- COSE, as go-webauthn stores it
	attestation_type TEXT NOT NULL DEFAULT '',
	transports       TEXT NOT NULL DEFAULT '[]',
	aaguid           BLOB,
	sign_count       INTEGER NOT NULL DEFAULT 0,
	backup_eligible  INTEGER NOT NULL DEFAULT 0,
	backup_state     INTEGER NOT NULL DEFAULT 0,
	created_at       TEXT NOT NULL,
	last_used_at     TEXT
);

CREATE INDEX idx_webauthn_user ON webauthn_credentials(user_id);
