package securityfeed

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"sort"
	"strings"
	"time"
)

// DecisionDigest binds an operator decision to substantive evidence, including
// prose the operator may have used. Retrieval/publication times, severity and
// exploitation badges are not applicability conditions. Ordering is immaterial.
func DecisionDigest(records []Record) string {
	var normalized []string
	for _, r := range records {
		if r.ConditionsDigest != "" {
			r.ConditionDetails = ""
		}
		r.Published, r.Modified = time.Time{}, time.Time{}
		r.Severity, r.Title, r.URL = "", "", ""
		r.KnownExploited = false
		r.CVEReferences = nil
		r.Ranges = sortedRanges(r.Ranges)
		r.AdditionalRanges = append([][]VersionRange(nil), r.AdditionalRanges...)
		for i := range r.AdditionalRanges {
			r.AdditionalRanges[i] = sortedRanges(r.AdditionalRanges[i])
		}
		sort.Slice(r.AdditionalRanges, func(i, j int) bool {
			a, _ := json.Marshal(r.AdditionalRanges[i])
			b, _ := json.Marshal(r.AdditionalRanges[j])
			return string(a) < string(b)
		})
		r.FixedReleases = append([]FixedRelease(nil), r.FixedReleases...)
		sort.Slice(r.FixedReleases, func(i, j int) bool {
			return r.FixedReleases[i].Version+r.FixedReleases[i].Channel < r.FixedReleases[j].Version+r.FixedReleases[j].Channel
		})
		b, _ := json.Marshal(r)
		normalized = append(normalized, string(b))
	}
	sort.Strings(normalized)
	b, _ := json.Marshal(normalized)
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// ReviewDigest identifies precisely the source records shown by the pending
// form. Unlike decision validity, it includes metadata such as severity.
func ReviewDigest(records []Record) string {
	var parts []string
	for _, r := range records {
		b, _ := json.Marshal(r)
		parts = append(parts, string(b))
	}
	sort.Strings(parts)
	b, _ := json.Marshal(parts)
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// Conditions arrive under the source byte limits. Hash complete conditions,
// never their potentially truncated diagnostic. Platform lists denote sets;
// known OR alternatives are also sets. Preserve unsupported expression order.
func conditionsDigest(value any) string {
	b, err := json.Marshal(value)
	if err != nil {
		return ""
	}
	var v any
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	if dec.Decode(&v) != nil {
		return ""
	}
	var canonical func(any)
	canonical = func(node any) {
		switch n := node.(type) {
		case map[string]any:
			isOR := n["operator"] == "OR" || n["Operator"] == "OR"
			for k, child := range n {
				if k == "negate" && child == false {
					delete(n, k) // Omitted negation defaults to false.
					continue
				}
				if k == "matchCriteriaId" {
					delete(n, k) // Correlation metadata; original snapshot retains it.
					continue
				}
				canonical(child)
				// These CVE fields are independent applicability collections;
				// status changes and arbitrary configurations remain ordered.
				unordered := false
				switch strings.ToLower(k) {
				case "versions", "affected", "adp", "cpeapplicability", "platforms", "modules", "cpes", "programfiles", "programroutines":
					unordered = true
				case "cpematch", "nodes", "children":
					unordered = isOR
				}
				if unordered {
					if list, ok := child.([]any); ok {
						sort.Slice(list, func(i, j int) bool {
							a, _ := json.Marshal(list[i])
							b, _ := json.Marshal(list[j])
							return string(a) < string(b)
						})
					}
				}
			}
		case []any:
			for _, child := range n {
				canonical(child)
			}
		}
	}
	canonical(v)
	b, _ = json.Marshal(v)
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func DecisionEligible(version string, evidence []Record) bool {
	if !KnownVersion(version) || len(evidence) == 0 || MatchEvidence(evidence, version) != Unassessed {
		return false
	}
	for _, r := range evidence {
		if r.ConditionsDigest == "" || r.EvidenceStatus() == EvidenceUnavailable {
			return false
		}
	}
	return true
}

func sortedRanges(in []VersionRange) []VersionRange {
	out := append([]VersionRange(nil), in...)
	sort.Slice(out, func(i, j int) bool {
		a, _ := json.Marshal(out[i])
		b, _ := json.Marshal(out[j])
		return string(a) < string(b)
	})
	return out
}
