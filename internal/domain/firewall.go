package domain

import "time"

// The zone/group firewall model (roadmap N4, docs/n4-firewall-design.md).
// Zones say where a packet is; groups say who an endpoint is. Everything is
// name-keyed: the authoring format is a YAML document, the write model is a
// transactional replace-all, and referential integrity is enforced by
// validation at import — a dangling name never reaches the store.

// FWZoneRole classifies a zone for lint defaults only (e.g. warn on a broad
// accept from an external zone). It never changes evaluation semantics.
type FWZoneRole string

const (
	FWRoleExternal FWZoneRole = "external"
	FWRoleInternal FWZoneRole = "internal"
	FWRoleDMZ      FWZoneRole = "dmz"
	FWRoleTransit  FWZoneRole = "transit"
)

// FWZoneSelf is the implicit destination zone meaning the routers themselves
// (RouterOS input). It is never stored in fw_zones; policy objects may name it
// as a destination.
const FWZoneSelf = "self"

type FWZone struct {
	Name      string
	Role      FWZoneRole
	IntraZone string // "allow" or "drop"; empty means DefaultIntraZone(Role)
	Comment   string
}

// DefaultIntraZone is what an unset intra_zone means: traffic between two
// members of an external zone is hairpin transit between untrusted
// interfaces and is dropped; every other zone allows it.
func DefaultIntraZone(role FWZoneRole) string {
	if role == FWRoleExternal {
		return "drop"
	}
	return "allow"
}

// FWBindInterface / FWBindSubnet are the two binding kinds: an interface (or
// VLAN interface) name on the device, or a CIDR.
const (
	FWBindInterface = "interface"
	FWBindSubnet    = "subnet"
)

// FWZoneBinding says what a zone means on one device. Exclusive: one
// interface or subnet belongs to exactly one zone per device.
type FWZoneBinding struct {
	Zone   string
	Device string
	Kind   string // FWBindInterface | FWBindSubnet
	Value  string
}

type FWGroup struct {
	Name    string
	Comment string
}

// FWGroupMember is one address in a group. An expired member is treated as
// absent by the evaluator and rendered with a RouterOS timeout, so temporary
// access cannot quietly become permanent.
type FWGroupMember struct {
	Group     string
	Address   string // IP or CIDR
	Comment   string
	ExpiresAt time.Time // zero = standing
}

// Active reports whether the membership still holds at t.
func (m FWGroupMember) Active(t time.Time) bool {
	return m.ExpiresAt.IsZero() || m.ExpiresAt.After(t)
}

// FWService is a named port set. Entries are "22/tcp", "8080-8090/tcp", or
// "@name" referencing another service (resolved, cycle-checked, at import).
type FWService struct {
	Name  string
	Ports []string
}

// FWEndpointKind is what a guardrail or grant endpoint names.
type FWEndpointKind string

const (
	FWEndpointZone  FWEndpointKind = "zone"
	FWEndpointGroup FWEndpointKind = "group"
	FWEndpointSelf  FWEndpointKind = "self" // destination only
)

type FWEndpoint struct {
	Kind FWEndpointKind
	Name string // empty for self
}

// FWGuardrail is a fleet-wide deny. Guardrails are deliberately unordered:
// any match blocks, and no lower tier can override.
type FWGuardrail struct {
	Src     FWEndpoint
	Dst     FWEndpoint
	Service string // "" = any
	Why     string
}

// FWGrant is an additive allow over a group: any member of Group reaches Dst
// on Service, from whatever zone it is in (unless a guardrail denies).
// Grants are unordered; adding a member can only ever add access.
type FWGrant struct {
	Group   string
	Dst     FWEndpoint
	Service string // "" = any
	Why     string
}

const (
	FWActionAllow  = "allow"
	FWActionDeny   = "deny"
	FWActionAccept = "accept" // pair defaults use accept/drop
	FWActionDrop   = "drop"
)

// FWPairRule is one ordered rule inside a zone-pair cell (ToZone may be
// "self"). Position orders within the cell only — there is no global rule
// order for an author to reason about.
type FWPairRule struct {
	FromZone string
	ToZone   string
	Position int
	Action   string // allow | deny
	SrcGroup string
	DstGroup string
	SrcAddr  string
	DstAddr  string
	Service  string // "" = any
	Why      string
}

// FWPairDefault is a zone pair's fallback verdict. A pair with none falls to
// the global default (drop).
type FWPairDefault struct {
	FromZone string
	ToZone   string
	Action   string // accept | drop
}

// FWPublish declares an exposed service: renders the dstnat rule and its
// filter accept together, and makes an undeclared dstnat rule a drift
// finding.
type FWPublish struct {
	Name     string
	Device   string
	FromZone string
	ToAddr   string
	Service  string
	Why      string
}

// FWTestEndpoint describes one side of a reachability assertion. Fields are
// each optional and combine (an address may also claim a zone when no subnet
// binding classifies it).
type FWTestEndpoint struct {
	Zone    string
	Group   string
	Address string
	Device  string
}

// FWTest is a reachability assertion evaluated against the model. An empty
// Service asks about a generic (unspecified) port: only rules without a
// service restriction decide it.
type FWTest struct {
	Name    string
	From    FWTestEndpoint
	To      FWTestEndpoint
	Service string
	Expect  string // allow | deny
}

// FWPolicy is the whole fleet-wide firewall intent, as stored. The fwpolicy
// package validates, compiles, evaluates and renders it.
type FWPolicy struct {
	Zones        []FWZone
	Bindings     []FWZoneBinding
	Groups       []FWGroup
	Members      []FWGroupMember
	Services     []FWService
	Guardrails   []FWGuardrail
	Grants       []FWGrant
	PairRules    []FWPairRule
	PairDefaults []FWPairDefault
	Publishes    []FWPublish
	Tests        []FWTest
	// MgmtSources are the addresses gonetik itself dials from — the tier-1
	// allow that makes a rendered policy unable to lock gonetik out. The
	// renderer refuses to render without at least one.
	MgmtSources []string
}

// FWRevision is one snapshot of the policy document, taken on every mutation
// batch so history is diffable and revertible.
type FWRevision struct {
	ID        int64
	CreatedAt time.Time
	Author    string
	Note      string
	YAML      string
}
