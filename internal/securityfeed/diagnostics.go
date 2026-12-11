package securityfeed

import (
	"encoding/json"
	"strings"
)

const diagnosticLimit = 16 << 10
const diagnosticOmitted = "[Truncated; consult the original source for the complete conditions.]"

// Inputs have already passed the feed byte limit. Compact JSON avoids the
// quadratic whitespace amplification that indentation of nested raw JSON causes.
// Diagnostics never participate in matching and must be rendered as untrusted text.
func conditionDetails(value any) string {
	b, err := json.Marshal(value)
	if err != nil {
		return "Conditions could not be displayed. Consult the original source."
	}
	if len(b) > diagnosticLimit {
		return diagnosticOmitted
	}
	return string(b)
}

// PartialRangeDetails bounds presentation before copying publisher strings.
// Matching still uses all original ranges.
func (r Record) PartialRangeDetails() string {
	var b strings.Builder
	for _, v := range r.Ranges {
		parts := []string{}
		if v.StartIncluding != "" {
			parts = append(parts, "From ", v.StartIncluding, " inclusive. ")
		}
		if v.StartExcluding != "" {
			parts = append(parts, "After ", v.StartExcluding, ". ")
		}
		if v.EndIncluding != "" {
			parts = append(parts, "Through ", v.EndIncluding, " inclusive. ")
		}
		if v.EndExcluding != "" {
			parts = append(parts, "Before ", v.EndExcluding, ". ")
		}
		if v.Exact != "" {
			parts = append(parts, "Exactly ", v.Exact, ". ")
		}
		parts = append(parts, "\n")
		for _, part := range parts {
			if len(part) > diagnosticLimit-len(diagnosticOmitted)-b.Len() {
				b.WriteString(diagnosticOmitted)
				return b.String()
			}
			b.WriteString(part)
		}
	}
	return b.String()
}
