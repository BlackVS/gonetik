package securityfeed

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestCVEQualifiersNeverBecomeAbsentOrConclusive(t *testing.T) {
	for _, product := range []string{
		`"vendor":"n/a","product":"n/a","versions":[{"version":"n/a","status":"affected"}]`,
		`"vendor":"MikroTik","product":"RouterOS","defaultStatus":"unaffected","versions":[{"version":"7.20","status":"affected"}]`,
	} {
		for _, qualifier := range []string{`"cpes":["cpe:2.3:o:mikrotik:routeros:*:*:*:*:*:*:*:*"]`, `"packageName":"routeros"`, `"packageURL":"pkg:generic/routeros"`, `"collectionURL":"https://example.test/packages"`, `"repo":"https://example.test/source"`, `"programFiles":["server.c"]`, `"programRoutines":[{"name":"login"}]`, `"platforms":["arm64"]`, `"modules":["ssh"]`} {
			doc := `{"dataType":"CVE_RECORD","dataVersion":"5.1","cveMetadata":{"cveId":"CVE-2026-10001","state":"PUBLISHED"},"containers":{"cna":{"affected":[{` + product + `,` + qualifier + `}]}}}`
			rec, err := ParseCVE(strings.NewReader(doc), "CVE-2026-10001")
			if err != nil {
				t.Fatal(err)
			}
			exclusion := Record{ApplicabilityComplete: true, Ranges: []VersionRange{{Exact: "7.0"}}}
			if rec.EvidenceStatus() != EvidenceDeclined || Match(rec, "7.20") != Unassessed || MatchEvidence([]Record{rec, exclusion}, "7.20") != Unassessed {
				t.Fatalf("qualifier ignored: %s %+v", qualifier, rec)
			}
		}
	}
	for _, container := range []string{
		`"cna":{"cpeApplicability":[{"nodes":[]}]}`,
		`"cna":{"configurations":[{"lang":"en","value":"Only when feature enabled"}]}`,
		`"cna":{},"adp":[{"affected":[{"vendor":"MikroTik","product":"RouterOS"}]}]`,
		`"cna":{},"adp":[{"cpeApplicability":[{"nodes":[]}]}]`,
	} {
		doc := `{"dataType":"CVE_RECORD","dataVersion":"5.1","cveMetadata":{"cveId":"CVE-2026-10001","state":"PUBLISHED"},"containers":{` + container + `}}`
		rec, err := ParseCVE(strings.NewReader(doc), "CVE-2026-10001")
		if err != nil || rec.EvidenceStatus() != EvidenceDeclined {
			t.Fatalf("container ignored: %+v %v", rec, err)
		}
	}
}

func TestAbsentConditionsAndLegacyCaches(t *testing.T) {
	var doc map[string]any
	if err := json.Unmarshal([]byte(sampleNVD), &doc); err != nil {
		t.Fatal(err)
	}
	cve := doc["vulnerabilities"].([]any)[0].(map[string]any)["cve"].(map[string]any)
	delete(cve, "configurations")
	body, _ := json.Marshal(doc)
	page, err := ParseNVD(strings.NewReader(string(body)), time.Now())
	if err != nil || page.Records[0].EvidenceStatus() != EvidenceAbsent {
		t.Fatalf("absent NVD: %+v %v", page, err)
	}
	placeholder := `{"dataType":"CVE_RECORD","dataVersion":"5.1","cveMetadata":{"cveId":"CVE-2026-10001","state":"PUBLISHED"},"containers":{"cna":{"affected":[{"vendor":"n/a","product":"n/a","versions":[{"version":"n/a","status":"affected"}]}]}}}`
	rec, err := ParseCVE(strings.NewReader(placeholder), "CVE-2026-10001")
	if err != nil || rec.EvidenceStatus() != EvidenceAbsent {
		t.Fatalf("placeholder: %+v %v", rec, err)
	}
	exclusion := Record{ApplicabilityComplete: true, Ranges: []VersionRange{{Exact: "7.0"}}}
	for _, legacy := range []Record{{Source: "cve-program", ApplicabilityAbsent: true}, {Source: "cve-program", ApplicabilityComplete: true, Ranges: []VersionRange{{Exact: "7.0"}}}} {
		if legacy.EvidenceStatus() != EvidenceUnavailable || MatchEvidence([]Record{legacy, exclusion}, "7.20") != Unassessed {
			t.Fatal("legacy cache cleared uncertainty")
		}
	}
	if DeclinedApplicability(exclusion, "unknown") {
		t.Fatal("missing inventory mislabeled as unsupported publisher condition")
	}
}

func TestUnavailableCVEHoldsRecovery(t *testing.T) {
	c := Client{HTTP: &http.Client{Transport: transportFunc(func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 404, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("")), Request: r}, nil
	})}}
	s, err := c.CVEProgram(context.Background(), []string{"CVE-2026-10001"})
	if err != nil || len(s.Records) != 1 {
		t.Fatalf("%+v %v", s, err)
	}
	rec := s.Records[0]
	exclusion := Record{ApplicabilityComplete: true, Ranges: []VersionRange{{Exact: "7.0"}}}
	if rec.EvidenceStatus() != EvidenceUnavailable || DeclinedApplicability(rec, "7.20") || MatchEvidence([]Record{rec, exclusion}, "7.20") != Unassessed {
		t.Fatal("unavailable record mishandled")
	}
}
