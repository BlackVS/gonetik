-- A report is one fleet-scoped queue item, with immutable admission inputs.
CREATE TABLE report_runs (
  run_id INTEGER PRIMARY KEY REFERENCES job_runs(id) ON DELETE CASCADE,
  intent TEXT NOT NULL,
  send_started INTEGER NOT NULL DEFAULT 0
);
