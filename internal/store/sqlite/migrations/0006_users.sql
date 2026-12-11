-- Per-user accounts: the web UI's first login factor. API tokens are
-- unchanged and remain the automation credential. session_epoch invalidates
-- live in-memory sessions when a user is disabled or credentials change.
CREATE TABLE users (
	id            INTEGER PRIMARY KEY,
	username      TEXT NOT NULL UNIQUE COLLATE NOCASE,
	password_hash TEXT NOT NULL,                 -- PHC string ($argon2id$...)
	role          TEXT NOT NULL DEFAULT 'read',  -- read|admin
	disabled      INTEGER NOT NULL DEFAULT 0,
	session_epoch INTEGER NOT NULL DEFAULT 0,
	created_at    TEXT NOT NULL,
	updated_at    TEXT NOT NULL,
	last_login_at TEXT
);
