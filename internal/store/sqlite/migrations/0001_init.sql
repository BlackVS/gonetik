-- Gonetik initial schema. Timestamps are RFC 3339 UTC text; JSON columns are
-- documented as such. One writer at a time (WAL, single writer connection).

CREATE TABLE credentials (
  id                INTEGER PRIMARY KEY,
  name              TEXT NOT NULL UNIQUE,
  username          TEXT NOT NULL,
  secret_ciphertext BLOB NOT NULL,            -- AES-256-GCM(json{password?,key_pem?,key_pass?}), nonce-prefixed
  key_slot          INTEGER NOT NULL DEFAULT 1,
  created_at        TEXT NOT NULL,
  updated_at        TEXT NOT NULL
);

CREATE TABLE devices (
  id            INTEGER PRIMARY KEY,
  name          TEXT NOT NULL UNIQUE,
  address       TEXT NOT NULL,
  port          INTEGER NOT NULL DEFAULT 22,
  driver        TEXT NOT NULL DEFAULT 'routeros',
  credential_id INTEGER REFERENCES credentials(id),
  status        TEXT NOT NULL DEFAULT 'unknown',  -- unknown|up|unreachable|auth_failed
  tags          TEXT NOT NULL DEFAULT '[]',        -- JSON array of strings
  os_version    TEXT NOT NULL DEFAULT '',
  board         TEXT NOT NULL DEFAULT '',
  serial        TEXT NOT NULL DEFAULT '',
  arch          TEXT NOT NULL DEFAULT '',
  last_seen_at  TEXT,
  created_at    TEXT NOT NULL,
  updated_at    TEXT NOT NULL
);

-- SSH host keys, TOFU: first connect stores, later mismatches hard-fail.
CREATE TABLE known_hosts (
  device_id   INTEGER PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
  key_type    TEXT NOT NULL,
  public_key  TEXT NOT NULL,               -- authorized_keys format
  fingerprint TEXT NOT NULL,               -- SHA256:...
  pinned_at   TEXT NOT NULL
);

CREATE TABLE device_groups (
  id        INTEGER PRIMARY KEY,
  name      TEXT NOT NULL UNIQUE,
  is_canary INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE device_group_members (
  group_id  INTEGER NOT NULL REFERENCES device_groups(id) ON DELETE CASCADE,
  device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  PRIMARY KEY (group_id, device_id)
);

CREATE TABLE config_snapshots (
  id             INTEGER PRIMARY KEY,
  device_id      INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  taken_at       TEXT NOT NULL,
  canon_sha256   TEXT NOT NULL,             -- hash of canonical form: the change-detection key
  raw_zstd       BLOB NOT NULL,
  canon_zstd     BLOB NOT NULL,
  os_version     TEXT NOT NULL DEFAULT '',
  changed        INTEGER NOT NULL,          -- differs from previous snapshot?
  reason         TEXT NOT NULL DEFAULT 'scheduled',
  job_run_id     INTEGER
);
CREATE INDEX idx_snapshots_device ON config_snapshots(device_id, taken_at DESC);

CREATE TABLE binary_backups (
  id                  INTEGER PRIMARY KEY,
  device_id           INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  taken_at            TEXT NOT NULL,
  os_version          TEXT NOT NULL,
  blob_id             TEXT NOT NULL,        -- file name in the encrypted blob store
  sha256              TEXT NOT NULL,
  size_bytes          INTEGER NOT NULL,
  backup_password_ref TEXT NOT NULL,        -- which secret encrypted the .backup itself
  reason              TEXT NOT NULL DEFAULT 'scheduled'
);
CREATE INDEX idx_binbackups_device ON binary_backups(device_id, taken_at DESC);

CREATE TABLE job_definitions (
  id              INTEGER PRIMARY KEY,
  name            TEXT NOT NULL UNIQUE,
  kind            TEXT NOT NULL,            -- config_backup|binary_backup|update_check|facts
  cron_expr       TEXT,
  target_selector TEXT NOT NULL DEFAULT '{}', -- JSON: {devices:[],groups:[],tags:[]}
  params          TEXT NOT NULL DEFAULT '{}', -- JSON object
  enabled         INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE job_runs (
  id            INTEGER PRIMARY KEY,
  definition_id INTEGER REFERENCES job_definitions(id) ON DELETE SET NULL,
  kind          TEXT NOT NULL,
  device_id     INTEGER REFERENCES devices(id) ON DELETE CASCADE,
  state         TEXT NOT NULL DEFAULT 'queued', -- queued|running|succeeded|failed|cancelled
  attempt       INTEGER NOT NULL DEFAULT 0,
  queued_at     TEXT NOT NULL,
  started_at    TEXT,
  finished_at   TEXT,
  error         TEXT NOT NULL DEFAULT '',
  output        TEXT NOT NULL DEFAULT ''
);
CREATE INDEX idx_job_runs_state ON job_runs(state, queued_at);

CREATE TABLE update_campaigns (
  id              INTEGER PRIMARY KEY,
  name            TEXT NOT NULL,
  target_version  TEXT NOT NULL,
  channel         TEXT NOT NULL DEFAULT 'stable',
  state           TEXT NOT NULL DEFAULT 'draft', -- draft|canary|canary_soak|rolling|paused|done|aborted
  canary_group_id INTEGER REFERENCES device_groups(id),
  soak_minutes    INTEGER NOT NULL DEFAULT 60,
  batch_size      INTEGER NOT NULL DEFAULT 5,
  created_at      TEXT NOT NULL,
  approved_by     TEXT,
  approved_at     TEXT
);

CREATE TABLE update_campaign_devices (
  campaign_id  INTEGER NOT NULL REFERENCES update_campaigns(id) ON DELETE CASCADE,
  device_id    INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  wave         INTEGER NOT NULL DEFAULT 0,  -- 0 = canary
  state        TEXT NOT NULL DEFAULT 'pending',
               -- see domain.CampaignDeviceState (pending|prebackup|installing|verifying|firmware|ok|failed|skipped)
  from_version TEXT NOT NULL DEFAULT '',
  to_version   TEXT NOT NULL DEFAULT '',
  error        TEXT NOT NULL DEFAULT '',
  PRIMARY KEY (campaign_id, device_id)
);

CREATE TABLE wg_profiles (
  id                INTEGER PRIMARY KEY,
  device_id         INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  iface_name        TEXT NOT NULL,
  listen_port       INTEGER,
  device_public_key TEXT NOT NULL DEFAULT '',
  address_cidr      TEXT NOT NULL DEFAULT '',
  endpoint_host     TEXT NOT NULL DEFAULT '',
  UNIQUE (device_id, iface_name)
);

CREATE TABLE wg_peers (
  id                     INTEGER PRIMARY KEY,
  profile_id             INTEGER NOT NULL REFERENCES wg_profiles(id) ON DELETE CASCADE,
  name                   TEXT NOT NULL,
  public_key             TEXT NOT NULL,
  private_key_ciphertext BLOB,               -- NULL when the key was not retained
  psk_ciphertext         BLOB,
  allowed_ips            TEXT NOT NULL,
  client_address         TEXT NOT NULL,
  disabled               INTEGER NOT NULL DEFAULT 0,
  created_at             TEXT NOT NULL
);

CREATE TABLE change_plans (
  id              INTEGER PRIMARY KEY,
  title           TEXT NOT NULL,
  script          TEXT NOT NULL,
  target_selector TEXT NOT NULL DEFAULT '{}',
  state           TEXT NOT NULL DEFAULT 'draft',
                  -- draft|previewed|approved|applying|done|rolled_back|failed
  created_by      TEXT NOT NULL DEFAULT '',
  approved_by     TEXT,
  created_at      TEXT NOT NULL
);

CREATE TABLE change_plan_devices (
  plan_id              INTEGER NOT NULL REFERENCES change_plans(id) ON DELETE CASCADE,
  device_id            INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  preview_diff         TEXT NOT NULL DEFAULT '',
  pre_snapshot_id      INTEGER,
  pre_binary_backup_id INTEGER,
  state                TEXT NOT NULL DEFAULT 'pending',
  error                TEXT NOT NULL DEFAULT '',
  PRIMARY KEY (plan_id, device_id)
);

CREATE TABLE api_tokens (
  id           INTEGER PRIMARY KEY,
  name         TEXT NOT NULL UNIQUE,
  token_hash   TEXT NOT NULL,               -- sha256 hex of the bearer token
  scopes       TEXT NOT NULL DEFAULT '["read"]', -- JSON array
  expires_at   TEXT,
  created_at   TEXT NOT NULL,
  last_used_at TEXT
);

CREATE TABLE audit_log (
  id        INTEGER PRIMARY KEY,
  at        TEXT NOT NULL,
  actor     TEXT NOT NULL,
  action    TEXT NOT NULL,
  device_id INTEGER,
  detail    TEXT NOT NULL DEFAULT '{}',     -- JSON
  mutating  INTEGER NOT NULL
);
CREATE INDEX idx_audit_at ON audit_log(at DESC);
