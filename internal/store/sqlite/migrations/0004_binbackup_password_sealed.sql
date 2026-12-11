-- The on-router backup password used to be purely re-derived from the
-- master key on demand; that breaks the moment the master key rotates,
-- because the already-encrypted .backup file on disk was created with
-- whatever password the OLD key derived, and can never be re-encrypted after
-- the fact. Going forward the actual (random) password is sealed and stored
-- here instead, so rotation can simply re-seal it under the new key.
-- NULL for backups taken before this change; those still fall back to the
-- old derivation scheme (and so cannot survive a key rotation).
ALTER TABLE binary_backups ADD COLUMN password_sealed BLOB;
