package securityfeed

import "testing"

func TestPrereleaseGapsRequireOwnEvidence(t *testing.T) {
	r := Record{ApplicabilityComplete: true, Ranges: []VersionRange{
		{StartIncluding: "7.0", EndExcluding: "7.23.4"},
		{StartIncluding: "7.24", EndExcluding: "7.24.2"},
	}}
	for version, want := range map[string]Applicability{
		"7.24beta1": Unassessed, "7.24rc9": Unassessed,
		"7.25beta1": Unassessed, "7.25rc1": Unassessed,
		"7.24.2rc1": Affected, "7.24.1": Affected,
		"7.24.2": NotAffected, "7.25": NotAffected,
	} {
		if got := Match(r, version); got != want {
			t.Errorf("%s: %s, want %s", version, got, want)
		}
	}
	// A boundary on another numeric release cannot clear this prerelease.
	r.Ranges = append(r.Ranges, VersionRange{StartIncluding: "7.25beta1", EndExcluding: "7.25beta3"})
	for version, want := range map[string]Applicability{
		"7.24rc1": Unassessed, "7.25beta2": Affected,
		"7.25beta3": NotAffected, "7.25beta10": NotAffected,
		"7.25rc1": NotAffected, "7.26beta1": Unassessed,
	} {
		if got := Match(r, version); got != want {
			t.Errorf("explicit %s: %s, want %s", version, got, want)
		}
	}
	stableExclusion := Record{ApplicabilityComplete: true, Ranges: []VersionRange{{Exact: "6.1"}}}
	if MatchEvidence([]Record{r, stableExclusion}, "7.24rc1") != Unassessed || !DeclinedApplicability(r, "7.24rc1") {
		t.Fatal("gap was erased by another source's exclusion")
	}
}

func TestStructuredApplicability(t *testing.T) {
	rec := Record{ApplicabilityComplete: true, Ranges: []VersionRange{{StartIncluding: "7.20", EndExcluding: "7.20.4"}, {StartIncluding: "7.21beta2", EndExcluding: "7.21beta10"}}}
	for _, tt := range []struct {
		version string
		want    Applicability
	}{
		{"7.19.9", NotAffected}, {"7.20", Affected}, {"7.20.3", Affected}, {"7.20.4", NotAffected},
		{"7.21beta9", Affected}, {"7.21beta10", NotAffected}, {"7.21rc1", NotAffected}, {"unknown", Unassessed}, {"7.20 weird", Unassessed},
	} {
		t.Run(tt.version, func(t *testing.T) {
			if got := Match(rec, tt.version); got != tt.want {
				t.Fatalf("got %s want %s", got, tt.want)
			}
		})
	}
	rec.ApplicabilityComplete = false
	if Match(rec, "7.20") != Unassessed {
		t.Fatal("incomplete expression treated as affected")
	}
	rec.Withdrawn = true
	if Match(rec, "7.20") != Withdrawn {
		t.Fatal("withdrawal lost")
	}
}

func TestUnsupportedRangeDoesNotProduceCleanResult(t *testing.T) {
	for _, r := range []VersionRange{{}, {EndExcluding: "later"}, {StartIncluding: "7.1", StartExcluding: "7.2"}, {Exact: "7.1", EndIncluding: "7.2"}} {
		if got := Match(Record{ApplicabilityComplete: true, Ranges: []VersionRange{r}}, "7.20"); got != Unassessed {
			t.Fatalf("range %+v produced %s", r, got)
		}
	}
}

func TestContradictoryRangeIsUnknown(t *testing.T) {
	for _, r := range []VersionRange{
		{StartIncluding: "7.20", EndExcluding: "7.10"},
		{StartIncluding: "7.20", EndExcluding: "7.20"},
		{StartExcluding: "7.20", EndIncluding: "7.20"},
	} {
		if got := Match(Record{ApplicabilityComplete: true, Ranges: []VersionRange{r}}, "7.25"); got != Unassessed {
			t.Fatalf("contradictory range %+v produced %s", r, got)
		}
	}
}
