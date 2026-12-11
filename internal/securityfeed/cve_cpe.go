package securityfeed

import (
	"bytes"
	"encoding/json"
	"strings"
)

// parseCNACPE retains each complete OR expression separately. Matching requires
// agreement with the CNA version list and every expression for the installed
// version; it never chooses one representation as authoritative.
func parseCNACPE(expressions []json.RawMessage) ([][]VersionRange, bool) {
	var sets [][]VersionRange
	for _, raw := range expressions {
		ranges, ok := parseCNACPEExpression(raw)
		if !ok {
			return nil, false
		}
		sets = append(sets, ranges)
	}
	return sets, len(sets) > 0
}

func parseCNACPEExpression(raw json.RawMessage) ([]VersionRange, bool) {
	var ranges []VersionRange
	var expression struct {
		Operator string `json:"operator"`
		Negate   bool   `json:"negate"`
		Nodes    []struct {
			Operator string `json:"operator"`
			Negate   bool   `json:"negate"`
			Matches  []struct {
				Vulnerable            bool            `json:"vulnerable"`
				Criteria              string          `json:"criteria"`
				VersionStartIncluding json.RawMessage `json:"versionStartIncluding"`
				VersionStartExcluding json.RawMessage `json:"versionStartExcluding"`
				VersionEndIncluding   json.RawMessage `json:"versionEndIncluding"`
				VersionEndExcluding   json.RawMessage `json:"versionEndExcluding"`
				MatchCriteriaID       string          `json:"matchCriteriaId"`
			} `json:"cpeMatch"`
		} `json:"nodes"`
	}
	// Unknown fields might express constraints. Do not silently ignore them.
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&expression) != nil || expression.Negate || expression.Operator != "OR" || len(expression.Nodes) == 0 {
		return nil, false
	}
	for _, node := range expression.Nodes {
		if node.Negate || node.Operator != "OR" || len(node.Matches) == 0 {
			return nil, false
		}
		for _, m := range node.Matches {
			p := strings.Split(m.Criteria, ":")
			// Publishers classify RouterOS as either an application or OS.
			// Both are accepted only with this exact vendor/product identity.
			if !m.Vulnerable || len(p) != 13 || p[0] != "cpe" || p[1] != "2.3" || (p[2] != "a" && p[2] != "o") || p[3] != "mikrotik" || p[4] != "routeros" {
				return nil, false
			}
			for _, qualifier := range p[6:] {
				if qualifier != "*" {
					return nil, false
				}
			}
			r := VersionRange{}
			for _, bound := range []struct {
				raw   json.RawMessage
				value *string
			}{
				{m.VersionStartIncluding, &r.StartIncluding}, {m.VersionStartExcluding, &r.StartExcluding},
				{m.VersionEndIncluding, &r.EndIncluding}, {m.VersionEndExcluding, &r.EndExcluding},
			} {
				value, ok := optionalVersionBound(bound.raw)
				if !ok {
					return nil, false
				}
				*bound.value = value
			}
			if p[5] != "*" {
				if !strictVersion.MatchString(p[5]) {
					return nil, false
				}
				r.Exact = p[5]
			}
			if _, ok := r.matches("0.0"); !ok {
				return nil, false
			}
			ranges = append(ranges, r)
		}
	}
	return ranges, len(ranges) > 0
}

// An omitted bound is open; an explicitly empty/null bound is invalid.
func optionalVersionBound(raw json.RawMessage) (string, bool) {
	if len(raw) == 0 {
		return "", true
	}
	var value string
	if json.Unmarshal(raw, &value) != nil || !strictVersion.MatchString(value) {
		return "", false
	}
	_, ok := compareVersion(value, value)
	return value, ok
}
