// Package advisory matches a fleet's RouterOS versions against locally
// mirrored security advisories (roadmap A2/A2a).
//
// The design follows what the September 2026 advisory taught, which the fleet
// failed at the time — two of three devices unpatched and gonetik silent:
//
//   - **Match the FIXED-IN version per release train, not a version range.**
//     A device on 7.23.1 is fixed by 7.23.4, not by 7.24.2. An operator on a
//     long-term train will not jump trains to take a patch, and telling them
//     to is advice they will rightly ignore. MikroTik publishes exactly one
//     fixed version per train, so that is what is stored and compared.
//
//   - **The vendor advisory is primary; a CVE record is corroboration.**
//     MikroTik published fixed versions days before NVD carried a CVSS vector,
//     and deliberately withheld detail "to give time to update your systems".
//     A feed that waits for NVD enrichment is late by design, so the fixed
//     versions — not the score — are the required field here.
//
//   - **Urgency is a property of the advisory, not of the score.** The
//     September 2026 issue scored 6.3 medium while the vendor shipped a fix
//     across every supported train simultaneously. Urgency is therefore
//     recorded explicitly by whoever curates the file, and the score is
//     carried only as context.
//
// The data is a local file the operator maintains or syncs. Nothing here calls
// home: a network controller that phones out on a schedule is a different
// product, and an air-gapped fleet needs this most.
package advisory

import (
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/BlackVS/gonetik/internal/rosver"
)

// Urgency is how quickly an advisory should be acted on. It is curated, not
// derived from a score.
type Urgency string

const (
	// UrgencyCritical: exploited, or trivially exploitable against the
	// management plane. Patch out of band.
	UrgencyCritical Urgency = "critical"
	// UrgencyHigh: the vendor shipped a fix across every supported train at
	// once, which is what MikroTik does when it means it.
	UrgencyHigh Urgency = "high"
	// UrgencyMedium / UrgencyLow: take it in the next maintenance window.
	UrgencyMedium Urgency = "medium"
	UrgencyLow    Urgency = "low"
)

// Advisory is one published security issue and the versions that fix it.
type Advisory struct {
	ID    string `yaml:"id"`
	Title string `yaml:"title"`
	URL   string `yaml:"url,omitempty"`
	// FixedIn is one version per release train, exactly as the vendor
	// publishes them (6.49.21, 7.23.4, 7.24.2, 7.25beta3). This is the field
	// the whole package turns on and the only one that is required.
	FixedIn   []string  `yaml:"fixed_in"`
	Urgency   Urgency   `yaml:"urgency"`
	Published time.Time `yaml:"published,omitempty"`
	// Score is carried for context and never used to rank. See the package
	// comment: the September 2026 issue scored 6.3 while the vendor patched
	// every train at once.
	Score string `yaml:"score,omitempty"`
	Note  string `yaml:"note,omitempty"`
}

// Feed is the local advisory file.
type Feed struct {
	Version int `yaml:"version"`
	// Updated is when a human last checked this file against the vendor.
	//
	// Required, because the dangerous failure of an offline feed is not being
	// wrong — it is going quiet. A file nobody has refreshed reports "no
	// device is behind a published fix" with exactly the confidence of one
	// that is current, and the fleet it is protecting drifts out from under
	// it. Recording the date lets the caller say how old the answer is.
	Updated    time.Time  `yaml:"updated"`
	Advisories []Advisory `yaml:"advisories"`
}

// Age is how long since the feed was last checked against the vendor.
func (f *Feed) Age(now time.Time) time.Duration { return now.Sub(f.Updated) }

// Verdict is what one advisory says about one device version.
type Verdict string

const (
	// NotAffected: the device is at or past the fix for its own train.
	NotAffected Verdict = "not-affected"
	// NeedsUpdate: a fix exists for this device's train and it is behind it.
	NeedsUpdate Verdict = "needs-update"
	// NoFixForTrain: the advisory fixes other trains but not this device's, so
	// staying on this train leaves it unpatched. Actionable, and different
	// from "you are one patch behind".
	NoFixForTrain Verdict = "no-fix-for-train"
	// Unknown: the device's version could not be placed. Never guessed —
	// calling it old reports a patched device as vulnerable, calling it new
	// hides a real one.
	Unknown Verdict = "unknown"
)

// Result is one advisory's verdict on one device.
type Result struct {
	Advisory Advisory
	Verdict  Verdict
	// FixedBy is the version that fixes this device's train, when there is one.
	FixedBy string
	// Why explains the verdict in the operator's terms.
	Why string
}

// Load reads a local advisory file.
func Load(path string) (*Feed, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var f Feed
	dec := yaml.NewDecoder(strings.NewReader(string(b)))
	dec.KnownFields(true) // a misspelled key must fail, not be ignored
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if err := f.Validate(); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &f, nil
}

// Validate refuses a feed that cannot be reasoned with.
func (f *Feed) Validate() error {
	if f.Version != 1 {
		return fmt.Errorf("version must be 1, got %d", f.Version)
	}
	if f.Updated.IsZero() {
		return fmt.Errorf("updated is required — without it a feed nobody has refreshed reports \"no findings\" as confidently as a current one")
	}
	seen := map[string]bool{}
	for i, a := range f.Advisories {
		where := fmt.Sprintf("advisory #%d", i+1)
		if a.ID != "" {
			where = a.ID
		}
		if a.ID == "" {
			return fmt.Errorf("%s: id is required — a finding nobody can look up is not actionable", where)
		}
		if seen[a.ID] {
			return fmt.Errorf("%s: listed twice", a.ID)
		}
		seen[a.ID] = true
		if len(a.FixedIn) == 0 {
			return fmt.Errorf("%s: fixed_in is required — without a fixed version there is nothing to compare a device against", where)
		}
		trains := map[string]bool{}
		for _, v := range a.FixedIn {
			pv, err := rosver.Parse(v)
			if err != nil {
				return fmt.Errorf("%s: fixed_in %q: %w", where, v, err)
			}
			if trains[pv.Train()] {
				return fmt.Errorf("%s: two fixed versions for train %s — a train has one fix", where, pv.Train())
			}
			trains[pv.Train()] = true
		}
		switch a.Urgency {
		case UrgencyCritical, UrgencyHigh, UrgencyMedium, UrgencyLow:
		case "":
			return fmt.Errorf("%s: urgency is required — it is curated from what the vendor did, not derived from a score", where)
		default:
			return fmt.Errorf("%s: urgency %q is not critical, high, medium or low", where, a.Urgency)
		}
	}
	return nil
}

// Check reports what one advisory says about a device running version.
func Check(a Advisory, version string) Result {
	dev, err := rosver.Parse(version)
	if err != nil {
		return Result{Advisory: a, Verdict: Unknown,
			Why: fmt.Sprintf("the device reports version %q, which cannot be placed against this advisory's fixed versions", version)}
	}

	var newest rosver.Version
	var haveNewest bool
	for _, f := range a.FixedIn {
		fv, err := rosver.Parse(f)
		if err != nil {
			continue // Validate rejects these on load; be defensive anyway
		}
		if !haveNewest || rosver.Less(newest, fv) {
			newest, haveNewest = fv, true
		}
		if fv.Train() != dev.Train() {
			continue
		}
		if rosver.Less(dev, fv) {
			return Result{Advisory: a, Verdict: NeedsUpdate, FixedBy: f,
				Why: fmt.Sprintf("fixed in %s on the %s train; this device is on %s", f, fv.Train(), version)}
		}
		return Result{Advisory: a, Verdict: NotAffected, FixedBy: f,
			Why: fmt.Sprintf("fixed in %s on the %s train; this device is on %s", f, fv.Train(), version)}
	}

	// No fix published for this device's train.
	if haveNewest && rosver.Less(newest, dev) {
		return Result{Advisory: a, Verdict: NotAffected,
			Why: fmt.Sprintf("this device is on %s, later than every version this advisory fixes", version)}
	}
	return Result{Advisory: a, Verdict: NoFixForTrain,
		Why: fmt.Sprintf("no fix was published for the %s train (fixed: %s) — this device cannot be patched without moving train",
			dev.Train(), strings.Join(a.FixedIn, ", "))}
}

// CheckAll runs every advisory in the feed against one version, returning only
// the results that need action, most urgent first.
func (f *Feed) CheckAll(version string) []Result {
	var out []Result
	for _, a := range f.Advisories {
		r := Check(a, version)
		if r.Verdict == NotAffected {
			continue
		}
		out = append(out, r)
	}
	sort.SliceStable(out, func(i, j int) bool {
		ri, rj := urgencyRank(out[i].Advisory.Urgency), urgencyRank(out[j].Advisory.Urgency)
		if ri != rj {
			return ri < rj
		}
		return out[i].Advisory.ID < out[j].Advisory.ID
	})
	return out
}

func urgencyRank(u Urgency) int {
	switch u {
	case UrgencyCritical:
		return 0
	case UrgencyHigh:
		return 1
	case UrgencyMedium:
		return 2
	default:
		return 3
	}
}
