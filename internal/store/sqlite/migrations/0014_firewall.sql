-- Zone/group firewall policy (roadmap N4, docs/n4-firewall-design.md).
--
-- The model is fleet-wide: zones say WHERE a packet is (bound per device to
-- interfaces and subnets, exclusively), groups say WHO an endpoint is (IPs,
-- multi-membership). Policy evaluates in fixed tiers: management-path allow,
-- guardrail denies (unordered), group grants (unordered, additive), per-zone-
-- pair ordered rules, pair default, global drop.
--
-- Rows reference each other BY NAME, not by id, mirroring declared_facts'
-- device-name subjects: the authoring format is a YAML document keyed by
-- names, the write model is a transactional replace-all from that document
-- (fw_revisions keeps history), and import validation enforces referential
-- integrity — a dangling name cannot get past Import. Granular editing (the
-- F2 web editor) may add tighter constraints when it needs them.
--
-- Devices are referenced by name too (not id): a policy may legitimately
-- mention a device before it is registered, and the audit-ack precedent
-- already keys operator statements by device name.

CREATE TABLE fw_zones (
    id         INTEGER PRIMARY KEY,
    name       TEXT NOT NULL UNIQUE,
    -- external | internal | dmz | transit; used by lint defaults only.
    role       TEXT NOT NULL DEFAULT 'internal',
    -- allow | drop: what happens to routed traffic between two interfaces of
    -- this zone. Bridged L2 traffic never reaches the filter either way.
    intra_zone TEXT NOT NULL DEFAULT 'allow',
    comment    TEXT NOT NULL DEFAULT ''
);

-- What a zone means on one device. kind is 'interface' (an interface or VLAN
-- interface name on that device) or 'subnet' (a CIDR — for zones reached
-- through another router, and for address-based classification).
-- The UNIQUE constraint is the exclusivity rule: one interface or subnet
-- belongs to exactly one zone per device.
CREATE TABLE fw_zone_bindings (
    id     INTEGER PRIMARY KEY,
    zone   TEXT NOT NULL,
    device TEXT NOT NULL,
    kind   TEXT NOT NULL,
    value  TEXT NOT NULL,
    UNIQUE (device, kind, value)
);

CREATE TABLE fw_groups (
    id      INTEGER PRIMARY KEY,
    name    TEXT NOT NULL UNIQUE,
    comment TEXT NOT NULL DEFAULT ''
);

-- expires_at is RFC3339 or '' (standing). An expired member is treated as
-- absent by the evaluator and rendered with a RouterOS timeout, so temporary
-- access cannot quietly become permanent — the declared-facts instinct.
CREATE TABLE fw_group_members (
    id         INTEGER PRIMARY KEY,
    grp        TEXT NOT NULL,
    address    TEXT NOT NULL,
    comment    TEXT NOT NULL DEFAULT '',
    expires_at TEXT NOT NULL DEFAULT '',
    UNIQUE (grp, address)
);

-- ports is a JSON array of entries: "22/tcp", "8080-8090/tcp", or "@name"
-- referencing another service (resolved and cycle-checked at import).
CREATE TABLE fw_services (
    id    INTEGER PRIMARY KEY,
    name  TEXT NOT NULL UNIQUE,
    ports TEXT NOT NULL DEFAULT '[]'
);

-- Guardrails: fleet-wide denies, deliberately UNORDERED — any match blocks,
-- and nothing below the tier can override. src/dst kind is 'zone' or 'group';
-- dst may also be 'self' (the routers themselves). service '' = any.
CREATE TABLE fw_guardrails (
    id       INTEGER PRIMARY KEY,
    src_kind TEXT NOT NULL,
    src_name TEXT NOT NULL DEFAULT '',
    dst_kind TEXT NOT NULL,
    dst_name TEXT NOT NULL DEFAULT '',
    service  TEXT NOT NULL DEFAULT '',
    why      TEXT NOT NULL
);

-- Grants: additive allows over groups, UNORDERED — any match admits (unless a
-- guardrail already denied). This is the tier that makes membership monotone:
-- adding an address to a group can only ever add access.
CREATE TABLE fw_grants (
    id       INTEGER PRIMARY KEY,
    grp      TEXT NOT NULL,
    dst_kind TEXT NOT NULL,
    dst_name TEXT NOT NULL DEFAULT '',
    service  TEXT NOT NULL DEFAULT '',
    why      TEXT NOT NULL
);

-- The ordered rules inside one zone-pair cell (to_zone may be 'self').
-- position orders within the cell only — there is no global rule order for
-- an author to reason about.
CREATE TABLE fw_pair_rules (
    id        INTEGER PRIMARY KEY,
    from_zone TEXT NOT NULL,
    to_zone   TEXT NOT NULL,
    position  INTEGER NOT NULL,
    action    TEXT NOT NULL,             -- allow | deny
    src_group TEXT NOT NULL DEFAULT '',
    dst_group TEXT NOT NULL DEFAULT '',
    src_addr  TEXT NOT NULL DEFAULT '',
    dst_addr  TEXT NOT NULL DEFAULT '',
    service   TEXT NOT NULL DEFAULT '',
    why       TEXT NOT NULL
);

-- A pair with no row here falls to the global default (drop).
CREATE TABLE fw_pair_defaults (
    id        INTEGER PRIMARY KEY,
    from_zone TEXT NOT NULL,
    to_zone   TEXT NOT NULL,
    action    TEXT NOT NULL,             -- accept | drop
    UNIQUE (from_zone, to_zone)
);

-- A declared exposed service: renders the dstnat rule AND its filter accept
-- together; a dstnat rule on any router with no declaration behind it becomes
-- a drift finding (F1).
CREATE TABLE fw_publishes (
    id        INTEGER PRIMARY KEY,
    name      TEXT NOT NULL UNIQUE,
    device    TEXT NOT NULL,
    from_zone TEXT NOT NULL,
    to_addr   TEXT NOT NULL,
    service   TEXT NOT NULL,
    why       TEXT NOT NULL
);

-- Reachability assertions. Evaluated against the model on every import and by
-- 'fw test'; a failing test blocks plan creation (F1). Endpoint columns are
-- each optional; empty service asks about a generic (unspecified) port.
CREATE TABLE fw_tests (
    id          INTEGER PRIMARY KEY,
    name        TEXT NOT NULL DEFAULT '',
    from_zone   TEXT NOT NULL DEFAULT '',
    from_group  TEXT NOT NULL DEFAULT '',
    from_addr   TEXT NOT NULL DEFAULT '',
    from_device TEXT NOT NULL DEFAULT '',
    to_zone     TEXT NOT NULL DEFAULT '',
    to_group    TEXT NOT NULL DEFAULT '',
    to_addr     TEXT NOT NULL DEFAULT '',
    to_device   TEXT NOT NULL DEFAULT '',
    service     TEXT NOT NULL DEFAULT '',
    expect      TEXT NOT NULL             -- allow | deny
);

-- Policy-level settings; today the one key is 'mgmt_sources' (JSON array of
-- the addresses gonetik itself dials from — the tier-1 allow that makes a
-- rendered policy unable to lock gonetik out).
CREATE TABLE fw_settings (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

-- Every mutation batch snapshots the whole policy as its YAML document, so
-- history is diffable and revertible (import an old revision to roll back).
CREATE TABLE fw_revisions (
    id         INTEGER PRIMARY KEY,
    created_at TEXT NOT NULL,
    author     TEXT NOT NULL DEFAULT '',
    note       TEXT NOT NULL DEFAULT '',
    yaml       TEXT NOT NULL
);
