package securityfeed

import "testing"

func TestDeclinedEvidenceCannotResolveIdentity(t *testing.T) {
	exclusion := Record{ApplicabilityComplete: true, Ranges: []VersionRange{{EndExcluding: "7.0"}}}
	for _, unknown := range []Record{
		{Source: "nvd", Ranges: []VersionRange{{EndExcluding: "7.18"}}},
		{ApplicabilityComplete: true, Ranges: []VersionRange{{Exact: "unsupported"}}},
	} {
		if !DeclinedApplicability(unknown, "7.10") || MatchEvidence([]Record{unknown, exclusion}, "7.10") != Unassessed {
			t.Fatalf("declined conditions erased: %+v", unknown)
		}
		if MatchEvidence([]Record{unknown, {Withdrawn: true}}, "7.10") != Unassessed {
			t.Fatal("withdrawal erased declined conditions")
		}
	}
	for _, context := range []Record{{Source: "mikrotik-security"}, {Source: "nvd", ApplicabilityAbsent: true}, {Source: "cve-program", ApplicabilityAbsent: true, ApplicabilityState: EvidenceAbsent}} {
		if DeclinedApplicability(context, "7.10") || MatchEvidence([]Record{context, exclusion}, "7.10") != NotAffected {
			t.Fatalf("pure context blocked exclusion: %+v", context)
		}
	}
}
