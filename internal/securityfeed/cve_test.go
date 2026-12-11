package securityfeed

import (
	"strings"
	"testing"
)

func TestCVEProgramStructuredApplicability(t *testing.T) {
	doc := `{"dataType":"CVE_RECORD","dataVersion":"5.1","cveMetadata":{"cveId":"CVE-2026-10001","state":"PUBLISHED","datePublished":"2026-11-01T00:00:00Z"},"containers":{"cna":{"affected":[{"vendor":"MikroTik","product":"RouterOS","defaultStatus":"unaffected","versions":[{"version":"7.20","lessThan":"7.21","versionType":"custom","status":"affected"}]}]}}}`
	rec, err := ParseCVE(strings.NewReader(doc), "CVE-2026-10001")
	if err != nil {
		t.Fatal(err)
	}
	if Match(rec, "7.20.1") != Affected || Match(rec, "7.21") != NotAffected {
		t.Fatalf("ranges: %+v", rec)
	}
	for _, candidate := range []string{
		strings.Replace(doc, `"defaultStatus":"unaffected"`, `"defaultStatus":"unknown"`, 1),
		strings.Replace(doc, `"product":"RouterOS"`, `"product":"Another product"`, 1),
		strings.Replace(doc, `"status":"affected"`, `"status":"affected","changes":[{"at":"7.20.1","status":"unaffected"}]`, 1),
	} {
		r, err := ParseCVE(strings.NewReader(candidate), "CVE-2026-10001")
		if err != nil {
			t.Fatal(err)
		}
		if Match(r, "7.20.1") != Unassessed {
			t.Fatal("unsupported applicability treated as conclusive")
		}
		if !DeclinedApplicability(r, "7.20.1") {
			t.Fatal("declined structured CNA conditions treated as absent")
		}
	}
	if _, err = ParseCVE(strings.NewReader(doc), "CVE-2026-10002"); err == nil {
		t.Fatal("identity mismatch accepted")
	}
}

func TestSharedIdentityConflictingEvidence(t *testing.T) {
	a := Record{ApplicabilityComplete: true, Ranges: []VersionRange{{EndExcluding: "7.21"}}}
	b := Record{ApplicabilityComplete: true, Ranges: []VersionRange{{EndExcluding: "7.19"}}}
	if MatchEvidence([]Record{a, b}, "7.20") != Unassessed {
		t.Fatal("conflict hidden")
	}
	if MatchEvidence([]Record{a, {}}, "7.20") != Affected {
		t.Fatal("unstructured description erased supported affected evidence")
	}
	if MatchEvidence([]Record{b, {}}, "7.20") != NotAffected {
		t.Fatal("context overrode supported exclusion")
	}
	if MatchEvidence([]Record{a, {Withdrawn: true}}, "7.20") != Unassessed {
		t.Fatal("withdrawal conflict hidden")
	}
}
