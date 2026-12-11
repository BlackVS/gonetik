-- Cross-process device lease: a claim visible across separate gonetik
-- invocations (the daemon and a CLI command both read/write this table),
-- complementing the in-process, in-memory claim in internal/jobs/engine.go.
CREATE TABLE device_locks (
  device_id   INTEGER PRIMARY KEY REFERENCES devices(id),
  owner       TEXT NOT NULL,
  acquired_at TEXT NOT NULL,
  expires_at  TEXT NOT NULL
);
