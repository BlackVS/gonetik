package advisory

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The real September 2026 advisory, with the fixed versions MikroTik actually
// published. Every assertion below is about this project's own fleet at the
// time it landed: ccr1036 on 7.24.1, chr-723 on 7.23.1, chr-724 on 7.24.2.
var sept2026 = Advisory{
	ID:      "CVE-2026-67278",
	Title:   "RouterOS accepts malformed RSA/PKCS#1 v1.5 signatures during X.509 validation",
	FixedIn: []string{"6.49.21", "7.23.4", "7.24.2", "7.25beta3"},
	Urgency: UrgencyHigh,
	Score:   "CVSS:4.0 6.3 MEDIUM",
}

// The whole point of A2a: a device is fixed by its OWN train's version.
func TestCheckMatchesTheFixForTheDevicesTrain(t *testing.T) {
	for _, tc := range []struct {
		version string
		want    Verdict
		fixedBy string
		why     string
	}{
		{"7.24.1", NeedsUpdate, "7.24.2", "ccr1036: one patch behind its train's fix"},
		{"7.23.1", NeedsUpdate, "7.23.4", "chr-723: three patches behind its train's fix"},
		{"7.24.2", NotAffected, "7.24.2", "chr-724: exactly on the fix"},
		{"7.24.5", NotAffected, "7.24.2", "later on the same train is still fixed"},
		{"6.49.20", NeedsUpdate, "6.49.21", "the long-term train has its own fix"},
		{"6.49.21", NotAffected, "6.49.21", "and is fixed by it"},
	} {
		got := Check(sept2026, tc.version)
		if got.Verdict != tc.want || got.FixedBy != tc.fixedBy {
			t.Errorf("%s: Check(%s) = %s fixedBy=%s, want %s fixedBy=%s",
				tc.why, tc.version, got.Verdict, got.FixedBy, tc.want, tc.fixedBy)
		}
	}
}

// A device on 7.23.1 is NOT fixed by 7.24.2. Telling a long-term-train
// operator to change trains is advice they will rightly ignore, and reporting
// them as fixed because a newer train has a patch would be worse.
func TestCheckDoesNotFixOneTrainWithAnothersPatch(t *testing.T) {
	got := Check(sept2026, "7.23.1")
	if got.Verdict != NeedsUpdate {
		t.Fatalf("7.23.1 is behind 7.23.4 and must be reported: %+v", got)
	}
	if got.FixedBy != "7.23.4" {
		t.Errorf("the fix offered must be for the device's own train, got %q", got.FixedBy)
	}
	if strings.Contains(got.Why, "7.24") {
		t.Errorf("a 7.23 device should not be pointed at a 7.24 release: %q", got.Why)
	}
}

// A train with no published fix is a different finding from being one patch
// behind — the device cannot be patched at all without moving train.
func TestCheckReportsATrainWithNoFix(t *testing.T) {
	got := Check(sept2026, "7.22.3")
	if got.Verdict != NoFixForTrain {
		t.Fatalf("the 7.22 train has no fix in this advisory: %+v", got)
	}
	if !strings.Contains(got.Why, "7.22") || !strings.Contains(got.Why, "7.23.4") {
		t.Errorf("the message must name the stranded train and what was fixed: %q", got.Why)
	}

	// A version later than everything the advisory fixes carries the fix
	// forward and is not a finding.
	if got := Check(sept2026, "7.26.0"); got.Verdict != NotAffected {
		t.Errorf("7.26.0 postdates every fixed version: %+v", got)
	}
}

// A version that cannot be placed is never guessed at: calling it old reports
// a patched device as vulnerable, calling it new hides a real one.
func TestCheckRefusesToGuessAnUnparseableVersion(t *testing.T) {
	for _, v := range []string{"", "unknown", "v7.24.2"} {
		if got := Check(sept2026, v); got.Verdict != Unknown {
			t.Errorf("Check(%q) = %s, want unknown", v, got.Verdict)
		}
	}
}

// Urgency is curated from what the vendor did, not derived from the score —
// the September 2026 issue scored 6.3 medium while MikroTik patched every
// supported train at once.
func TestCheckAllRanksByCuratedUrgencyNotScore(t *testing.T) {
	low := Advisory{ID: "AAA-low-but-alphabetically-first", FixedIn: []string{"7.24.9"}, Urgency: UrgencyLow}
	f := &Feed{Version: 1, Updated: time.Now(), Advisories: []Advisory{low, sept2026}}
	got := f.CheckAll("7.24.1")
	if len(got) != 2 {
		t.Fatalf("both advisories leave 7.24.1 behind: %+v", got)
	}
	if got[0].Advisory.ID != sept2026.ID {
		t.Errorf("the high-urgency advisory must come first even though the other sorts earlier by id: %s", got[0].Advisory.ID)
	}
	// And a device that is fixed drops out entirely.
	if n := len(f.CheckAll("7.24.9")); n != 0 {
		t.Errorf("7.24.9 is at or past both fixes; want no results, got %d", n)
	}
}

// The feed must refuse what it cannot reason with, rather than load a file
// that quietly checks nothing.
func TestLoadRefusesAnUnusableFeed(t *testing.T) {
	for name, body := range map[string]string{
		"no version":      "advisories: []\n",
		"no id":           "version: 1\nadvisories:\n  - {fixed_in: [7.24.2], urgency: high}\n",
		"no fixed_in":     "version: 1\nadvisories:\n  - {id: X, urgency: high}\n",
		"no urgency":      "version: 1\nadvisories:\n  - {id: X, fixed_in: [7.24.2]}\n",
		"bad urgency":     "version: 1\nadvisories:\n  - {id: X, fixed_in: [7.24.2], urgency: spicy}\n",
		"unparseable fix": "version: 1\nadvisories:\n  - {id: X, fixed_in: [\"v7.24.2\"], urgency: high}\n",
		"two per train":   "version: 1\nadvisories:\n  - {id: X, fixed_in: [7.24.1, 7.24.2], urgency: high}\n",
		"duplicate id":    "version: 1\nadvisories:\n  - {id: X, fixed_in: [7.24.2], urgency: high}\n  - {id: X, fixed_in: [7.23.4], urgency: high}\n",
		"misspelled key":  "version: 1\nadvisories:\n  - {id: X, fixedin: [7.24.2], urgency: high}\n",
	} {
		p := filepath.Join(t.TempDir(), "feed.yaml")
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(p); err == nil {
			t.Errorf("%s: loaded without error; an unusable feed must be refused, not silently check nothing", name)
		}
	}
}

func TestLoadAcceptsARealFeed(t *testing.T) {
	const body = `version: 1
updated: 2026-09-06
advisories:
  - id: CVE-2026-67278
    title: RouterOS accepts malformed RSA/PKCS#1 v1.5 signatures during X.509 validation
    url: https://mikrotik.com/supportsec/september-2026-vulnerability/
    fixed_in: [6.49.21, 7.23.4, 7.24.2, 7.25beta3]
    urgency: high
    score: "CVSS:4.0 6.3 MEDIUM"
    note: vendor shipped across every supported train at once
`
	p := filepath.Join(t.TempDir(), "feed.yaml")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if len(f.Advisories) != 1 || f.Advisories[0].Urgency != UrgencyHigh {
		t.Fatalf("feed: %+v", f)
	}
	// The fleet as it stood when this advisory landed.
	for version, want := range map[string]Verdict{
		"7.24.1": NeedsUpdate, // ccr1036
		"7.23.1": NeedsUpdate, // chr-723
		"7.24.2": NotAffected, // chr-724
	} {
		if got := Check(f.Advisories[0], version); got.Verdict != want {
			t.Errorf("%s: %s, want %s (%s)", version, got.Verdict, want, got.Why)
		}
	}
}
