package securityfeed

import (
	"strings"
	"testing"
	"time"
)

const sampleNVD = `{"format":"NVD_CVE","version":"2.0","totalResults":1,"startIndex":0,"resultsPerPage":1,"vulnerabilities":[{"cve":{"id":"CVE-2099-12345","vulnStatus":"Analyzed","published":"2026-11-26T12:00:00.000","lastModified":"2026-11-26T13:00:00.000","descriptions":[{"lang":"en","value":"Synthetic fixture"}],"configurations":[{"nodes":[{"operator":"OR","negate":false,"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:o:mikrotik:routeros:*:*:*:*:*:*:*:*","versionStartIncluding":"7.20","versionEndExcluding":"7.20.4"}]}]}]}}]}`

func TestNVDUsesStructuredEvidence(t *testing.T) {
	for _, tt := range []struct {
		name, body string
		want       Applicability
	}{
		{"range", sampleNVD, Affected},
		{"other product", strings.Replace(sampleNVD, ":routeros:", ":winbox:", 1), Unassessed},
		{"condition", strings.Replace(sampleNVD, `"OR"`, `"AND"`, 1), Unassessed},
		{"negation", strings.Replace(sampleNVD, `"negate":false`, `"negate":true`, 1), Unassessed},
		{"rejected", strings.Replace(sampleNVD, `"Analyzed"`, `"Rejected"`, 1), Withdrawn},
	} {
		t.Run(tt.name, func(t *testing.T) {
			p, err := ParseNVD(strings.NewReader(tt.body), time.Now())
			if err != nil {
				t.Fatal(err)
			}
			if len(p.Records) != 1 || Match(p.Records[0], "7.20.1") != tt.want {
				t.Fatalf("unexpected applicability: %+v", p)
			}
		})
	}
}

func TestFeedJSONRejectsTruncationAndPaginationMismatch(t *testing.T) {
	for _, body := range []string{sampleNVD[:len(sampleNVD)-1], sampleNVD + `{}`, strings.Replace(sampleNVD, `"totalResults":1`, `"totalResults":0`, 1)} {
		if _, err := ParseNVD(strings.NewReader(body), time.Now()); err == nil {
			t.Fatal("bad response accepted")
		}
	}
	if _, err := ParseKEV(strings.NewReader(`{"catalogVersion":"test","count":2,"vulnerabilities":[]}`)); err == nil {
		t.Fatal("incomplete KEV accepted")
	}
	kev, err := ParseKEV(strings.NewReader(`{"catalogVersion":"test","count":1,"vulnerabilities":[{"cveID":"CVE-2099-12345"}]}`))
	if err != nil || !kev["CVE-2099-12345"] {
		t.Fatalf("KEV: %v, %v", kev, err)
	}
}
