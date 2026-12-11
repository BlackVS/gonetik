-- Declared facts: operator-stated truths gonetik cannot discover for itself.
--
-- Some things that decide how gonetik should judge or configure a device do not
-- live in any device's config or facts. A router with no OSPF templates is
-- broken or deliberately isolated; a service enabled by default is an oversight
-- or an accepted choice; IPsec between two offices is blocked not by either
-- router but by the transit in between. gonetik cannot read these; a human
-- declares them, dated and attributed, because a claim about the outside world
-- is perishable (a transit provider unblocks a port; a decommissioned box comes
-- back). See the roadmap's S0b.
--
-- The scope names WHAT the fact is about:
--   device  — subject is a device name.
--   path    — subject is a site-pair, e.g. "ua<->gb" (for the N3 renderer).
--   link    — subject is a specific tunnel/link id.
-- Only the device scope has a consumer today (the config audit, which reads
-- kind='audit-ack' to accept a finding). path/link are modelled for N3 and
-- netchecker, which do not exist yet.
--
-- key/value carry the kind's payload: for audit-ack, key is the rule id being
-- accepted and value is unused; for a future transport fact, value would be the
-- chosen transport. (scope, subject, kind, key) is unique — one standing
-- declaration per thing.
CREATE TABLE declared_facts (
    id          INTEGER PRIMARY KEY,
    scope       TEXT NOT NULL,
    subject     TEXT NOT NULL,
    kind        TEXT NOT NULL,
    key         TEXT NOT NULL DEFAULT '',
    value       TEXT NOT NULL DEFAULT '',
    reason      TEXT NOT NULL DEFAULT '',
    declared_by TEXT NOT NULL DEFAULT '',
    declared_at TEXT NOT NULL,
    -- expires_at is RFC3339, or '' for a standing fact that never expires. A
    -- perishable claim (a blocked path, a temporary acceptance) sets it, and
    -- consumers treat an expired fact as absent — the workaround does not
    -- outlive the problem it was declared for.
    expires_at  TEXT NOT NULL DEFAULT ''
);

CREATE UNIQUE INDEX idx_declared_facts_unique
    ON declared_facts (scope, subject, kind, key);
