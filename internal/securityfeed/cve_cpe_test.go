package securityfeed

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func TestCVERepeatedCPERanges(t *testing.T) {
	body, err := os.ReadFile("testdata/CVE-2026-86060.json")
	if err != nil {
		t.Fatal(err)
	}
	rec, err := ParseCVE(bytes.NewReader(body), "CVE-2026-86060")
	if err != nil {
		t.Fatal(err)
	}
	for version, want := range map[string]Applicability{
		"6.49.20": Affected, "6.49.21": NotAffected,
		"7.23.3": Affected, "7.23.4": NotAffected,
		"7.24": Affected, "7.24.1": Affected, "7.24.2": NotAffected,
		"7.24.4": NotAffected, "7.25": NotAffected,
	} {
		if got := Match(rec, version); got != want {
			t.Errorf("%s: got %s, want %s", version, got, want)
		}
	}
	// Metadata from KEV does not change version applicability.
	rec.KnownExploited = true
	if MatchEvidence([]Record{rec}, "7.24.2") != NotAffected {
		t.Error("fixed KEV record not resolved")
	}
}

func TestCVECPESetEquivalence(t *testing.T) {
	body, err := os.ReadFile("testdata/CVE-2026-86060.json")
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"reorder", "duplicate", "os", "missing", "extra", "multiple expressions", "numeric spelling", "adp", "qualified cna", "invalid range", "expression negation", "node and", "omitted outer operator"} {
		t.Run(mode, func(t *testing.T) {
			var doc map[string]any
			if err := json.Unmarshal(body, &doc); err != nil {
				t.Fatal(err)
			}
			containers := doc["containers"].(map[string]any)
			cna := containers["cna"].(map[string]any)
			expr := cna["cpeApplicability"].([]any)[0].(map[string]any)
			node := expr["nodes"].([]any)[0].(map[string]any)
			matches := node["cpeMatch"].([]any)
			want := Unassessed
			switch mode {
			case "expression negation":
				expr["negate"] = true
			case "node and":
				node["operator"] = "AND"
			case "omitted outer operator":
				delete(expr, "operator")
			case "reorder":
				matches[0], matches[2] = matches[2], matches[0]
				want = NotAffected
			case "duplicate":
				node["cpeMatch"] = append(matches, matches[0])
				want = NotAffected
			case "os":
				for _, m := range matches {
					v := m.(map[string]any)
					v["criteria"] = strings.Replace(v["criteria"].(string), ":a:", ":o:", 1)
				}
				want = NotAffected
			case "numeric spelling":
				for _, m := range matches {
					v := m.(map[string]any)
					if v["versionStartIncluding"] == "7.0" {
						v["versionStartIncluding"] = "7.0.0"
					}
					if v["versionStartIncluding"] == "7.24" {
						v["versionStartIncluding"] = "7.24.0"
					}
				}
				want = NotAffected
			case "missing":
				want = NotAffected
				node["cpeMatch"] = matches[:2]
			case "extra":
				want = NotAffected
				node["cpeMatch"] = append(matches, map[string]any{"vulnerable": true, "criteria": "cpe:2.3:a:mikrotik:routeros:7.25:*:*:*:*:*:*:*"})
			case "adp":
				containers["adp"] = []any{map[string]any{"cpeApplicability": cna["cpeApplicability"]}}
			case "multiple expressions":
				want = NotAffected
				cna["cpeApplicability"] = []any{expr, expr}
			case "qualified cna":
				cna["affected"].([]any)[0].(map[string]any)["platforms"] = []string{"arm"}
			case "invalid range":
				cna["affected"].([]any)[0].(map[string]any)["versions"].([]any)[0].(map[string]any)["version"] = "8.0"
				matches[0].(map[string]any)["versionStartIncluding"] = "8.0"
			}
			changed, err := json.Marshal(doc)
			if err != nil {
				t.Fatal(err)
			}
			rec, err := ParseCVE(bytes.NewReader(changed), "CVE-2026-86060")
			if err != nil {
				t.Fatal(err)
			}
			if got := Match(rec, "7.24.2"); got != want {
				t.Fatalf("got %s, want %s", got, want)
			}
		})
	}
}

func TestCVECPEConditionsStayUnassessed(t *testing.T) {
	body, err := os.ReadFile("testdata/CVE-2026-86060.json")
	if err != nil {
		t.Fatal(err)
	}
	for name, replacement := range map[string][2]string{
		"and":               {`"operator": "OR"`, `"operator": "AND"`},
		"negation":          {`"negate": false`, `"negate": true`},
		"other product":     {`a:mikrotik:routeros:`, `a:mikrotik:winbox:`},
		"hardware":          {`a:mikrotik:routeros:`, `h:mikrotik:routeros:`},
		"qualifier":         {`routeros:*:*:*:*:*:*:*:*`, `routeros:*:*:*:*:*:arm:*:*`},
		"nonvulnerable":     {`"vulnerable": true`, `"vulnerable": false`},
		"unknown condition": {`"nodes": [`, `"unsupportedConstraint": true, "nodes": [`},
	} {
		t.Run(name, func(t *testing.T) {
			changed := strings.Replace(string(body), replacement[0], replacement[1], 1)
			if changed == string(body) {
				t.Fatal("mutation did not apply")
			}
			rec, err := ParseCVE(strings.NewReader(changed), "CVE-2026-86060")
			if err != nil {
				t.Fatal(err)
			}
			for _, version := range []string{"7.24.1", "7.24.2", "7.25"} {
				if Match(rec, version) != Unassessed || !DeclinedApplicability(rec, version) {
					t.Fatalf("%s: unsupported constraint lost", version)
				}
			}
		})
	}
}
