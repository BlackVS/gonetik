-- Edition identity is local installation state, never subscription status.
CREATE TABLE installation_edition (
 id INTEGER PRIMARY KEY CHECK(id=1),
 edition TEXT NOT NULL CHECK(edition IN ('community','home','pro','full'))
);
