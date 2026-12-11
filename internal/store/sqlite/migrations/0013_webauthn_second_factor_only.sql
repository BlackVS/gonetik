-- gosec2fa v0.5.0: a WebAuthn credential registered through the security-key
-- profile (non-resident, touch-only) may only ever serve the second-factor
-- step, never a discoverable login. The registration contract decides the
-- kind, so it must be persisted with the credential. Existing rows are full
-- passkeys — the default preserves their behavior.
ALTER TABLE webauthn_credentials ADD COLUMN second_factor_only INTEGER NOT NULL DEFAULT 0;
