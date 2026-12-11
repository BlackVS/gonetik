package securityfeed

import (
	"bytes"
	"encoding/json"
	"os"
	"testing"
	"time"
)

func TestCVERepresentationsAgreeForInstalledVersion(t *testing.T) {
	for _, id := range []string{"CVE-2026-67279", "CVE-2026-67277"} {
		t.Run(id, func(t *testing.T) {
			body, err := os.ReadFile("testdata/" + id + ".json")
			if err != nil {
				t.Fatal(err)
			}
			rec, err := ParseCVE(bytes.NewReader(body), id)
			if err != nil {
				t.Fatal(err)
			}
			// Exercise the normalized cache, not only the parser's in-memory result.
			snap := Snapshot{Source: "cve-program", Format: 1, ParserVersion: ParserVersion("cve-program"), FetchedAt: time.Now(), Records: []Record{rec}}
			cached, err := json.Marshal(snap)
			if err != nil {
				t.Fatal(err)
			}
			var restored Snapshot
			if err = json.Unmarshal(cached, &restored); err != nil {
				t.Fatal(err)
			}
			rec = restored.Records[0]
			if len(rec.AdditionalRanges) != 1 {
				t.Fatal("CPE representation lost in cache")
			}
			for version, want := range map[string]Applicability{
				"6.49.20": Affected, "6.49.21": Unassessed,
				"7.23.3": Affected, "7.23.4": Unassessed,
				"7.24.1": Affected, "7.24.2": Unassessed,
				"7.25": Unassessed, "7.25.1": NotAffected, "7.25.2": NotAffected,
				"7.26beta1": Unassessed, "unknown": Unassessed,
			} {
				if got := Match(rec, version); got != want {
					t.Errorf("%s: %s, want %s", version, got, want)
				}
			}
			if !ConflictingEvidence([]Record{rec}, "7.24.2") || ConflictingEvidence([]Record{rec}, "7.25.2") {
				t.Fatal("conflict not version-specific")
			}
			// A separate source cannot hide a disagreement within this source.
			for _, r := range []VersionRange{{EndExcluding: "7.26"}, {EndExcluding: "7.24.2"}} {
				other := Record{ApplicabilityComplete: true, Ranges: []VersionRange{r}}
				if MatchEvidence([]Record{other, rec}, "7.24.2") != Unassessed {
					t.Fatal("internal conflict hidden by another source")
				}
			}
			if MatchEvidence([]Record{rec}, "7.25.2") != NotAffected {
				t.Fatal("agreement not exposed to consumers")
			}
			restored.ParserVersion = 3
			if !restored.NeedsApplicabilityRefresh() {
				t.Fatal("old parser cache not invalidated")
			}
		})
	}
}

func TestCVEConsensusDoesNotDiscardUnsupportedConditions(t *testing.T) {
	body, err := os.ReadFile("testdata/CVE-2026-67279.json")
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"platforms", "configurations", "adp", "invalid range", "empty expression", "unknown constraint"} {
		t.Run(field, func(t *testing.T) {
			var doc map[string]any
			if err := json.Unmarshal(body, &doc); err != nil {
				t.Fatal(err)
			}
			containers := doc["containers"].(map[string]any)
			cna := containers["cna"].(map[string]any)
			switch field {
			case "platforms":
				cna["affected"].([]any)[0].(map[string]any)["platforms"] = []string{"arm"}
			case "configurations":
				cna["configurations"] = []string{"only when a service is enabled"}
			case "adp":
				containers["adp"] = []any{map[string]any{"affected": []any{map[string]any{"product": "RouterOS"}}}}
			case "invalid range":
				cna["affected"].([]any)[0].(map[string]any)["versions"].([]any)[0].(map[string]any)["lessThan"] = "unknown"
			case "empty expression":
				cna["cpeApplicability"] = append(cna["cpeApplicability"].([]any), map[string]any{"operator": "OR", "nodes": []any{}})
			case "unknown constraint":
				cna["cpeApplicability"].([]any)[0].(map[string]any)["extraConstraint"] = true
			}
			changed, err := json.Marshal(doc)
			if err != nil {
				t.Fatal(err)
			}
			rec, err := ParseCVE(bytes.NewReader(changed), "CVE-2026-67279")
			if err != nil {
				t.Fatal(err)
			}
			if Match(rec, "7.25.2") != Unassessed {
				t.Fatal("unsupported condition erased by agreement")
			}
		})
	}
}

func TestCVECPERangesWithoutPrimaryRemainUnassessed(t *testing.T) {
	body, err := os.ReadFile("testdata/CVE-2026-67279.json")
	if err != nil {
		t.Fatal(err)
	}
	for _, placeholder := range []bool{false, true} {
		var doc map[string]any
		if err := json.Unmarshal(body, &doc); err != nil {
			t.Fatal(err)
		}
		cna := doc["containers"].(map[string]any)["cna"].(map[string]any)
		delete(cna, "affected")
		if placeholder {
			cna["affected"] = []any{map[string]any{"vendor": "n/a", "product": "n/a", "versions": []any{map[string]any{"version": "n/a", "status": "affected"}}}}
		}
		changed, err := json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		rec, err := ParseCVE(bytes.NewReader(changed), "CVE-2026-67279")
		if err != nil {
			t.Fatal(err)
		}
		exclusion := Record{ApplicabilityComplete: true, Ranges: []VersionRange{{EndExcluding: "7.24.2"}}}
		if rec.EvidenceStatus() != EvidenceDeclined || MatchEvidence([]Record{rec, exclusion}, "7.24.2") != Unassessed {
			t.Fatal("CPE conditions without a primary version list became absent")
		}
	}
}

func TestCVEExplicitInvalidCPEBoundsStayUnassessed(t *testing.T) {
	body, err := os.ReadFile("testdata/CVE-2026-67279.json")
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"versionStartIncluding", "versionStartExcluding", "versionEndIncluding", "versionEndExcluding"} {
		for _, value := range []any{"", nil, "unknown", 7.25} {
			var doc map[string]any
			if err := json.Unmarshal(body, &doc); err != nil {
				t.Fatal(err)
			}
			cna := doc["containers"].(map[string]any)["cna"].(map[string]any)
			m := cna["cpeApplicability"].([]any)[0].(map[string]any)["nodes"].([]any)[0].(map[string]any)["cpeMatch"].([]any)[0].(map[string]any)
			delete(m, "versionStartIncluding")
			delete(m, "versionEndExcluding")
			// Keep one legitimate opposing bound so dropping the invalid field
			// would yield an apparently usable half-open range.
			if field == "versionStartIncluding" || field == "versionStartExcluding" {
				m["versionEndExcluding"] = "7.25.1"
			} else {
				m["versionStartIncluding"] = "8.0"
			}
			m[field] = value
			changed, err := json.Marshal(doc)
			if err != nil {
				t.Fatal(err)
			}
			rec, err := ParseCVE(bytes.NewReader(changed), "CVE-2026-67279")
			if err != nil {
				t.Fatal(err)
			}
			if Match(rec, "7.25.2") != Unassessed {
				t.Fatalf("%s=%v accepted", field, value)
			}
			delete(m, field)
			changed, err = json.Marshal(doc)
			if err != nil {
				t.Fatal(err)
			}
			rec, err = ParseCVE(bytes.NewReader(changed), "CVE-2026-67279")
			if err != nil {
				t.Fatal(err)
			}
			if Match(rec, "7.25.2") != NotAffected {
				t.Fatalf("legitimately omitted %s refused", field)
			}
		}
	}
}

func TestCVEExplicitInvalidPrimaryBoundsStayUnassessed(t *testing.T) {
	body, err := os.ReadFile("testdata/CVE-2026-67279.json")
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"lessThan", "lessThanOrEqual"} {
		for _, value := range []any{"", nil, "unknown", 7.25} {
			var doc map[string]any
			if err := json.Unmarshal(body, &doc); err != nil {
				t.Fatal(err)
			}
			cna := doc["containers"].(map[string]any)["cna"].(map[string]any)
			v := cna["affected"].([]any)[0].(map[string]any)["versions"].([]any)[0].(map[string]any)
			delete(v, "lessThan")
			delete(v, "lessThanOrEqual")
			v[field] = value
			changed, err := json.Marshal(doc)
			if err != nil {
				t.Fatal(err)
			}
			rec, err := ParseCVE(bytes.NewReader(changed), "CVE-2026-67279")
			if err != nil {
				t.Fatal(err)
			}
			if Match(rec, "7.25.2") != Unassessed {
				t.Fatalf("%s=%v accepted", field, value)
			}
			delete(v, field)
			changed, err = json.Marshal(doc)
			if err != nil {
				t.Fatal(err)
			}
			rec, err = ParseCVE(bytes.NewReader(changed), "CVE-2026-67279")
			if err != nil {
				t.Fatal(err)
			}
			if Match(rec, "7.25.2") != NotAffected || Match(rec, "7.24") != Affected {
				t.Fatalf("legitimate exact primary entry refused without %s", field)
			}
		}
	}
}

func TestCVERequiresPrimaryVersion(t *testing.T) {
	body, err := os.ReadFile("testdata/CVE-2026-67279.json")
	if err != nil {
		t.Fatal(err)
	}
	for _, withCPE := range []bool{true, false} {
		for _, value := range []string{"missing", "empty", "null", "invalid"} {
			var doc map[string]any
			if err := json.Unmarshal(body, &doc); err != nil {
				t.Fatal(err)
			}
			cna := doc["containers"].(map[string]any)["cna"].(map[string]any)
			if !withCPE {
				delete(cna, "cpeApplicability")
			}
			v := cna["affected"].([]any)[0].(map[string]any)["versions"].([]any)[0].(map[string]any)
			switch value {
			case "missing":
				delete(v, "version")
			case "empty":
				v["version"] = ""
			case "null":
				v["version"] = nil
			case "invalid":
				v["version"] = "unknown"
			}
			changed, err := json.Marshal(doc)
			if err != nil {
				t.Fatal(err)
			}
			rec, err := ParseCVE(bytes.NewReader(changed), "CVE-2026-67279")
			if err != nil {
				t.Fatal(err)
			}
			if rec.EvidenceStatus() != EvidenceDeclined || Match(rec, "7.25.2") != Unassessed {
				t.Fatalf("required primary version %s became open bound", value)
			}
		}
	}
}
