-- Attempt generation is separate from the last-good parsed snapshot.
ALTER TABLE security_feed_state ADD COLUMN attempted_parser INTEGER NOT NULL DEFAULT 0;
ALTER TABLE security_feed_state ADD COLUMN parsed_parser INTEGER NOT NULL DEFAULT 0;
