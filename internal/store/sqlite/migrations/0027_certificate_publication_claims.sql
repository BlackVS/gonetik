-- A claim survives failure/restart and prevents any second writer for an ID.
CREATE TABLE certificate_publication_claims (
  operation_id TEXT PRIMARY KEY NOT NULL REFERENCES certificate_captures(operation_id),
  claimed_at TEXT NOT NULL
);
CREATE TRIGGER certificate_publication_claim_verified BEFORE INSERT ON certificate_publication_claims
WHEN NOT EXISTS(SELECT 1 FROM certificate_captures WHERE operation_id=NEW.operation_id AND state='verified')
BEGIN SELECT RAISE(ABORT,'certificate capture is not verified'); END;
CREATE TRIGGER certificate_publication_claim_immutable BEFORE UPDATE ON certificate_publication_claims
BEGIN SELECT RAISE(ABORT,'immutable certificate publication claim'); END;
CREATE TRIGGER certificate_publication_claim_retained BEFORE DELETE ON certificate_publication_claims
BEGIN SELECT RAISE(ABORT,'certificate publication claim must be retained'); END;
