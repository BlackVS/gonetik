// Package capability describes immutable, compiled local operations. Remote
// subscription claims cannot change this set or disable an acquired operation.
package capability

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
)

type ID string

const (
	Passkey        ID = "auth.passkey"
	HardwareFactor ID = "auth.hardware_factor"
	Email          ID = "notify.email"
	Telegram       ID = "notify.telegram"
	Webhook        ID = "notify.webhook"
	PDF            ID = "reports.pdf"
	ReportSchedule ID = "reports.schedule"
	S3             ID = "storage.s3"
	Changes        ID = "configuration.changes"
	Firewall       ID = "configuration.firewall"
	WireGuard      ID = "configuration.wireguard"
)

type descriptor struct {
	id      ID
	edition string
	needs   []ID
}

// The catalog is public metadata. It neither contains nor loads implementations.
var catalog = [...]descriptor{
	{Passkey, "home", nil},
	{HardwareFactor, "home", []ID{Passkey}},
	{Email, "home", nil},
	{Telegram, "home", nil},
	{Webhook, "pro", nil},
	{PDF, "pro", nil},
	{ReportSchedule, "pro", []ID{PDF, Email}},
	{S3, "pro", nil},
	{Changes, "home", nil},
	{Firewall, "home", []ID{Changes}},
	{WireGuard, "home", []ID{Changes}},
}

// Set is a value, with no shared mutable slices or maps. Its zero value is the
// Community optional capability set; the common workflows need no paid module.
type Set struct{ bits uint64 }

func lookup(id ID) (int, descriptor, bool) {
	for i, d := range catalog {
		if d.id == id {
			return i, d, true
		}
	}
	return 0, descriptor{}, false
}

// Compose validates the root's requested registrations before workers start.
// An unknown capability, duplicate module or missing dependency fails startup.
func Compose(ids ...ID) (Set, error) {
	var result Set
	for _, id := range ids {
		i, _, ok := lookup(id)
		if !ok {
			return Set{}, fmt.Errorf("unknown local capability %q", id)
		}
		bit := uint64(1) << i
		if result.bits&bit != 0 {
			return Set{}, fmt.Errorf("duplicate local capability %q", id)
		}
		result.bits |= bit
	}
	for _, d := range catalog {
		if !result.Has(d.id) {
			continue
		}
		for _, dependency := range d.needs {
			if !result.Has(dependency) {
				return Set{}, fmt.Errorf("local capability %q requires %q", d.id, dependency)
			}
		}
	}
	return result, nil
}

func (s Set) Has(id ID) bool {
	i, _, ok := lookup(id)
	return ok && s.bits&(uint64(1)<<i) != 0
}

// IDs returns a fresh sorted copy, safe for presentation and manifest hashing.
func (s Set) IDs() []ID {
	result := make([]ID, 0)
	for _, d := range catalog {
		if s.Has(d.id) {
			result = append(result, d.id)
		}
	}
	slices.Sort(result)
	return result
}

// Digest uses a versioned domain and a sorted JSON array, independent of the
// order in which an edition root registers its modules.
func (s Set) Digest() string {
	raw, _ := json.Marshal(s.IDs())
	digest := sha256.Sum256(append([]byte("gonetik-local-capabilities-v1\n"), raw...))
	return hex.EncodeToString(digest[:])
}

type Unavailable struct {
	Code            string `json:"code"`
	Capability      ID     `json:"capability"`
	RequiredEdition string `json:"required_edition"`
	Message         string `json:"message"`
}

func (e *Unavailable) Error() string { return e.Message }

// Require belongs after authentication and authorization and before admission
// or dispatch. It does not inspect or accept remote subscription claims.
func (s Set) Require(id ID) error {
	if s.Has(id) {
		return nil
	}
	_, d, ok := lookup(id)
	if !ok {
		return fmt.Errorf("unknown local capability %q", id)
	}
	return &Unavailable{
		Code: "capability_unavailable", Capability: id, RequiredEdition: d.edition,
		Message: fmt.Sprintf("This binary does not include %s; it is available in the %s edition or above.", id, d.edition),
	}
}
