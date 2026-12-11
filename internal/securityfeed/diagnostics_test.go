package securityfeed

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"
)

func TestCVEApplicabilityExplanation(t *testing.T) {
	for _, tc := range []struct {
		id      string
		state   EvidenceState
		verdict Applicability
	}{
		{"CVE-2026-67279", EvidenceSupported, Unassessed},
		{"CVE-2026-67277", EvidenceSupported, Unassessed},
		{"CVE-2018-7445", EvidenceAbsent, Unassessed},
		{"CVE-2026-67278", EvidenceSupported, Affected},
		{"CVE-2026-86060", EvidenceSupported, NotAffected},
	} {
		t.Run(tc.id, func(t *testing.T) {
			b, err := os.ReadFile("testdata/" + tc.id + ".json")
			if err != nil {
				t.Fatal(err)
			}
			rec, err := ParseCVE(bytes.NewReader(b), tc.id)
			if err != nil {
				t.Fatal(err)
			}
			if rec.EvidenceStatus() != tc.state || Match(rec, "7.24.2") != tc.verdict {
				t.Fatalf("unexpected verdict: %+v", rec)
			}
			if tc.state == EvidenceDeclined && (rec.ApplicabilityReason == "" || rec.ConditionDetails == "") {
				t.Fatal("declined reason missing")
			}
			if tc.id == "CVE-2026-67279" && (!strings.Contains(rec.ConditionDetails, "7.25.1") || len(rec.Ranges) != 3) {
				t.Fatal("contradictory evidence lost")
			}
		})
	}
}

func TestConditionDiagnosticBound(t *testing.T) {
	s := conditionDetails(strings.Repeat("a", 40000))
	if len(s) > 17000 || !strings.Contains(s, "Truncated") {
		t.Fatal("unbounded diagnostic")
	}
}

func TestNVDDeclinedConditionExplanation(t *testing.T) {
	var doc map[string]any
	if err := json.Unmarshal([]byte(sampleNVD), &doc); err != nil {
		t.Fatal(err)
	}
	cve := doc["vulnerabilities"].([]any)[0].(map[string]any)["cve"].(map[string]any)
	cve["configurations"].([]any)[0].(map[string]any)["operator"] = "AND"
	b, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	page, err := ParseNVD(bytes.NewReader(b), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	rec := page.Records[0]
	if rec.EvidenceStatus() != EvidenceDeclined || rec.ApplicabilityReason == "" || !strings.Contains(rec.ConditionDetails, "AND") || Match(rec, "7.24.2") != Unassessed {
		t.Fatalf("lost diagnostic or unsafe verdict: %+v", rec)
	}
}

func TestConditionDiagnosticDeepRawJSON(t *testing.T) {
	raw := json.RawMessage(strings.Repeat("[", 2000) + "0" + strings.Repeat("]", 2000))
	got := conditionDetails(raw)
	if len(got) != len(raw) || !json.Valid([]byte(got)) {
		t.Fatal("nested JSON was expanded or damaged")
	}
}

func TestPartialRangeDiagnosticBound(t *testing.T) {
	for _, ranges := range [][]VersionRange{
		{{Exact: strings.Repeat("x", 1<<20)}},
		make([]VersionRange, 20000),
	} {
		got := (Record{Ranges: ranges}).PartialRangeDetails()
		if len(got) > diagnosticLimit || !strings.Contains(got, "Truncated") {
			t.Fatalf("range diagnostic not bounded: %d", len(got))
		}
	}
	got := (Record{Ranges: []VersionRange{{StartIncluding: "7.24", EndExcluding: "7.24.2"}}}).PartialRangeDetails()
	if got != "From 7.24 inclusive. Before 7.24.2. \n" {
		t.Fatalf("lost readable bounds: %q", got)
	}
}
