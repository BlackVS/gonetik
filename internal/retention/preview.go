// Package retention computes advisory backup retention decisions without I/O.
package retention

import (
	"fmt"
	"sort"
	"time"
	_ "time/tzdata" // Keep named calendar zones available in standalone binaries.
)

type Kind string

const (
	Text   Kind = "text"
	Binary Kind = "binary"
)

// Policy applies independently to each device, artifact kind and text export mode.
// Zero counts disable individual rules; all zero retains everything.
type Policy struct {
	KeepLast int
	Weekly   int
	Monthly  int
	Yearly   int
	Timezone string
}

// Artifact contains metadata only. Callers must supply a complete inventory and
// current rollback references, not a page of a backup listing.
type Artifact struct {
	ID                 int64
	DeviceID           int64
	Kind               Kind
	Sensitive          bool
	TakenAt            time.Time
	RollbackReferenced bool
	Protected          bool
}

type Decision struct {
	Artifact Artifact
	Keep     bool
	Reasons  []string
}

// Preview returns decisions sorted by device, kind, mode, then newest timestamp
// and highest ID. It never changes input and returns no decisions on invalid input.
// A result is advisory: it must not be used as a cached deletion authorization.
func Preview(policy Policy, inventory []Artifact) ([]Decision, error) {
	if policy.KeepLast < 0 || policy.Weekly < 0 || policy.Monthly < 0 || policy.Yearly < 0 {
		return nil, fmt.Errorf("retention counts must be non-negative")
	}
	if policy.Timezone == "" || policy.Timezone == "Local" {
		return nil, fmt.Errorf("retention requires an explicit timezone")
	}
	zone, err := time.LoadLocation(policy.Timezone)
	if err != nil {
		return nil, fmt.Errorf("retention timezone: %w", err)
	}
	type identity struct {
		kind Kind
		id   int64
	}
	seen := make(map[identity]bool, len(inventory))
	items := append([]Artifact(nil), inventory...)
	for _, a := range items {
		if a.ID <= 0 || a.DeviceID <= 0 || a.TakenAt.IsZero() || (a.Kind != Text && a.Kind != Binary) || (a.Kind == Binary && a.Sensitive) {
			return nil, fmt.Errorf("invalid retention artifact metadata")
		}
		key := identity{a.Kind, a.ID}
		if seen[key] {
			return nil, fmt.Errorf("duplicate retention artifact %s/%d", a.Kind, a.ID)
		}
		seen[key] = true
	}
	sort.Slice(items, func(i, j int) bool {
		a, b := items[i], items[j]
		if a.DeviceID != b.DeviceID {
			return a.DeviceID < b.DeviceID
		}
		if a.Kind != b.Kind {
			return a.Kind < b.Kind
		}
		if a.Sensitive != b.Sensitive {
			return !a.Sensitive
		}
		if !a.TakenAt.Equal(b.TakenAt) {
			return a.TakenAt.After(b.TakenAt)
		}
		return a.ID > b.ID
	})
	out := make([]Decision, len(items))
	for start := 0; start < len(items); {
		end := start + 1
		for end < len(items) && sameGroup(items[start], items[end]) {
			end++
		}
		previewGroup(policy, zone, items[start:end], out[start:end])
		start = end
	}
	return out, nil
}

func sameGroup(a, b Artifact) bool {
	return a.DeviceID == b.DeviceID && a.Kind == b.Kind && a.Sensitive == b.Sensitive
}

func previewGroup(p Policy, zone *time.Location, items []Artifact, out []Decision) {
	var ordinary []Artifact
	var positions []int
	for i, a := range items {
		if a.Protected {
			out[i] = Decision{Artifact: a, Keep: true, Reasons: []string{"manual_protection"}}
		} else {
			ordinary = append(ordinary, a)
			positions = append(positions, i)
		}
	}
	if len(ordinary) == 0 {
		return
	}
	decisions := make([]Decision, len(ordinary))
	previewUnprotectedGroup(p, zone, ordinary, decisions)
	for i, position := range positions {
		out[position] = decisions[i]
	}
}

func previewUnprotectedGroup(p Policy, zone *time.Location, items []Artifact, out []Decision) {
	disabled := p.KeepLast == 0 && p.Weekly == 0 && p.Monthly == 0 && p.Yearly == 0
	baseline := 0
	for i, a := range items {
		out[i].Artifact = a
		if a.ID > items[baseline].ID {
			baseline = i
		}
		if disabled {
			out[i].Keep = true
			out[i].Reasons = []string{"policy_disabled"}
		} else if i < p.KeepLast {
			out[i].Keep = true
			out[i].Reasons = []string{"keep_last"}
		}
	}
	if !disabled {
		selectPeriods(out, p.Weekly, "weekly", func(t time.Time) string {
			year, week := t.In(zone).ISOWeek()
			return fmt.Sprintf("%d/%d", year, week)
		})
		selectPeriods(out, p.Monthly, "monthly", func(t time.Time) string { return t.In(zone).Format("2006-01") })
		selectPeriods(out, p.Yearly, "yearly", func(t time.Time) string { return t.In(zone).Format("2006") })
	}
	for i := range out {
		d := &out[i]
		if len(d.Reasons) == 0 {
			d.Reasons = []string{"outside_policy"}
		}
		// Baselines follow the store's MAX(id) contract even after a clock jump.
		if items[i].Kind == Text && i == baseline {
			protect(d, "newest_text_baseline")
		}
		if items[i].Kind == Binary && i == 0 {
			protect(d, "newest_binary")
		}
		if items[i].RollbackReferenced {
			protect(d, "rollback_reference")
		}
	}
}

func protect(d *Decision, reason string) {
	d.Keep = true
	d.Reasons = append(d.Reasons, reason)
}

// Coverage by an earlier rule skips this rule only. Duplicates in a period
// selected by this rule are final decisions that coarser rules cannot revive.
func selectPeriods(out []Decision, count int, name string, period func(time.Time) string) {
	if count == 0 {
		return
	}
	covered := make(map[string]bool)
	for _, d := range out {
		if d.Keep {
			covered[period(d.Artifact.TakenAt)] = true
		}
	}
	selected := make(map[string]bool)
	for i := range out {
		d := &out[i]
		if len(d.Reasons) != 0 {
			continue
		}
		key := period(d.Artifact.TakenAt)
		if covered[key] {
			continue
		}
		if selected[key] {
			d.Reasons = []string{"covered_" + name}
			continue
		}
		if len(selected) == count {
			break
		}
		selected[key] = true
		d.Keep = true
		d.Reasons = []string{"keep_" + name}
	}
}
