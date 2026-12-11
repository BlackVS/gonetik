package securityfeed

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestDecisionRequiresCompleteConditionBinding(t *testing.T) {
	r := Record{Source: "cve-program", ID: "CVE-2026-12345", ApplicabilityState: EvidenceDeclined, ConditionDetails: diagnosticOmitted}
	if DecisionEligible("7.25.2", []Record{r}) {
		t.Fatal("legacy truncated conditions accepted")
	}
	r.ConditionsDigest = conditionsDigest(map[string]any{"platforms": []string{"arm64"}})
	if !DecisionEligible("7.25.2", []Record{r}) {
		t.Fatal("complete binding refused")
	}
}

func TestNVDDecisionBindingIncludesOmittedConditions(t *testing.T) {
	var doc map[string]any
	if err := json.Unmarshal([]byte(sampleNVD), &doc); err != nil {
		t.Fatal(err)
	}
	cve := doc["vulnerabilities"].([]any)[0].(map[string]any)["cve"].(map[string]any)
	cfg := cve["configurations"].([]any)[0].(map[string]any)
	parse := func(value string) Record {
		t.Helper()
		cfg["operator"] = value
		b, _ := json.Marshal(doc)
		p, err := ParseNVD(bytes.NewReader(b), time.Now())
		if err != nil {
			t.Fatal(err)
		}
		return p.Records[0]
	}
	a := parse(strings.Repeat("x", 20000))
	b := parse(strings.Repeat("y", 20000))
	if a.ConditionDetails != diagnosticOmitted || b.ConditionDetails != diagnosticOmitted || a.ConditionsDigest == b.ConditionsDigest || DecisionDigest([]Record{a}) == DecisionDigest([]Record{b}) {
		t.Fatal("NVD omitted conditions lost from binding")
	}
}

func TestDecisionDigestTracksConditionsNotRefreshMetadata(t *testing.T) {
	original := Record{Source: "nvd", ID: "CVE-2026-12345", Description: "Conditions", Ranges: []VersionRange{{EndExcluding: "7.24.2"}, {EndExcluding: "6.49.21"}}}
	before := DecisionDigest([]Record{original})
	changed := original
	changed.Modified = time.Now()
	changed.Title = "New headline"
	changed.KnownExploited = true
	changed.Severity = "CRITICAL"
	changed.Ranges = []VersionRange{original.Ranges[1], original.Ranges[0]}
	if DecisionDigest([]Record{changed}) != before {
		t.Fatal("metadata/order change invalidated conditions")
	}
	if original.Ranges[0].EndExcluding != "7.24.2" {
		t.Fatal("input mutated")
	}
	changed.Description = "New conditions"
	if DecisionDigest([]Record{changed}) == before {
		t.Fatal("changed operator evidence ignored")
	}
	changed = original
	changed.ConditionDetails = `{"platform":"different"}`
	if DecisionDigest([]Record{changed}) == before {
		t.Fatal("unsupported conditions ignored")
	}
}
