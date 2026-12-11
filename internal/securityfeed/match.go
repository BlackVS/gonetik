package securityfeed

import (
	"regexp"
	"strconv"
	"strings"

	"github.com/BlackVS/gonetik/internal/rosver"
)

// VersionRange is explicitly supplied applicability evidence, not a range
// inferred from the first fixed release mentioned in a description.
type VersionRange struct {
	Exact          string `json:"exact,omitempty"`
	StartIncluding string `json:"start_including,omitempty"`
	StartExcluding string `json:"start_excluding,omitempty"`
	EndIncluding   string `json:"end_including,omitempty"`
	EndExcluding   string `json:"end_excluding,omitempty"`
}

type Applicability string

const (
	Affected    Applicability = "affected"
	NotAffected Applicability = "not-affected"
	Unassessed  Applicability = "unassessed"
	Withdrawn   Applicability = "withdrawn"
)

var strictVersion = regexp.MustCompile(`^[0-9]+\.[0-9]+(?:\.[0-9]+)?(?:(beta|rc)([0-9]+))?$`)

func KnownVersion(version string) bool {
	_, ok := compareVersion(strings.TrimSpace(version), strings.TrimSpace(version))
	return ok
}

// MatchEvidence combines only already-confirmed shared identities. Explicit
// conflicting assessments require attention; an unstructured description is
// not a contradiction of a supported affected range from another source.
func MatchEvidence(records []Record, version string) Applicability {
	affected, unaffected, withdrawn, unknown, declined := false, false, false, false, false
	for _, rec := range records {
		if _, conflict := matchRepresentations(rec, version); conflict {
			return Unassessed
		}
		switch Match(rec, version) {
		case Affected:
			affected = true
		case NotAffected:
			unaffected = true
		case Withdrawn:
			withdrawn = true
		default:
			unknown = true
			declined = declined || DeclinedApplicability(rec, version) || rec.EvidenceStatus() == EvidenceUnavailable
		}
	}
	if affected && (unaffected || withdrawn) {
		return Unassessed
	}
	if affected {
		return Affected
	}
	if declined {
		return Unassessed
	}
	if unaffected {
		return NotAffected
	}
	if unknown {
		return Unassessed
	}
	if withdrawn {
		return Withdrawn
	}
	return Unassessed
}

// DeclinedApplicability does not infer what an unsupported condition means.
// It keeps that uncertainty distinct from an observation with no conditions.
func DeclinedApplicability(rec Record, version string) bool {
	if Match(rec, version) != Unassessed {
		return false
	}
	if rec.EvidenceStatus() == EvidenceDeclined {
		return true
	}
	// Missing inventory is not an unsupported publisher expression.
	return KnownVersion(version) && rec.EvidenceStatus() == EvidenceSupported
}

// ConflictingEvidence distinguishes contradictory supported assertions from
// publisher context that supplies no usable version conditions.
func ConflictingEvidence(records []Record, version string) bool {
	affected, excluded := false, false
	for _, rec := range records {
		if _, conflict := matchRepresentations(rec, version); conflict {
			return true
		}
		switch Match(rec, version) {
		case Affected:
			affected = true
		case NotAffected, Withdrawn:
			excluded = true
		}
	}
	return affected && excluded
}

func compareVersion(a, b string) (int, bool) {
	ma, mb := strictVersion.FindStringSubmatch(a), strictVersion.FindStringSubmatch(b)
	if ma == nil || mb == nil {
		return 0, false
	}
	va, ea := rosver.Parse(a)
	vb, eb := rosver.Parse(b)
	if ea != nil || eb != nil {
		return 0, false
	}
	pa, pb := va.Pre, vb.Pre
	va.Pre, vb.Pre = "", ""
	if c := rosver.Compare(va, vb); c != 0 {
		return c, true
	}
	if pa == pb {
		return 0, true
	}
	if pa == "" {
		return 1, true
	}
	if pb == "" {
		return -1, true
	}
	if ma[1] != mb[1] {
		if ma[1] == "beta" {
			return -1, true
		}
		return 1, true
	}
	na, ea := strconv.ParseUint(ma[2], 10, 64)
	nb, eb := strconv.ParseUint(mb[2], 10, 64)
	if ea != nil || eb != nil {
		return 0, false
	}
	if na < nb {
		return -1, true
	}
	if na > nb {
		return 1, true
	}
	return 0, true
}

func (r VersionRange) matches(version string) (bool, bool) {
	if r.StartIncluding != "" && r.StartExcluding != "" || r.EndIncluding != "" && r.EndExcluding != "" {
		return false, false
	}
	if r.Exact != "" {
		if r.StartIncluding+r.StartExcluding+r.EndIncluding+r.EndExcluding != "" {
			return false, false
		}
		c, ok := compareVersion(version, r.Exact)
		return c == 0, ok
	}
	if r.StartIncluding+r.StartExcluding+r.EndIncluding+r.EndExcluding == "" {
		return false, false
	}
	lower, upper := r.StartIncluding+r.StartExcluding, r.EndIncluding+r.EndExcluding
	if lower != "" && upper != "" {
		c, ok := compareVersion(lower, upper)
		if !ok || c > 0 || c == 0 && (r.StartExcluding != "" || r.EndExcluding != "") {
			return false, false
		}
	}
	matched := true
	for _, bound := range []struct {
		value     string
		direction int
		inclusive bool
	}{
		{r.StartIncluding, 1, true}, {r.StartExcluding, 1, false}, {r.EndIncluding, -1, true}, {r.EndExcluding, -1, false},
	} {
		if bound.value == "" {
			continue
		}
		c, ok := compareVersion(version, bound.value)
		if !ok {
			return false, false
		}
		if c*bound.direction < 0 || c == 0 && !bound.inclusive {
			matched = false
		}
	}
	return matched, true
}

// Match declines incomplete applicability instead of silently dropping the
// unsupported portion of a logical expression. Product filtering happens in
// the source adapter; these ranges apply specifically to RouterOS.
func Match(rec Record, version string) Applicability {
	result, _ := matchRepresentations(rec, version)
	return result
}

func matchRepresentations(rec Record, version string) (Applicability, bool) {
	if rec.Withdrawn {
		return Withdrawn, false
	}
	version = strings.TrimSpace(version)
	if rec.EvidenceStatus() != EvidenceSupported || !rec.ApplicabilityComplete || len(rec.Ranges) == 0 {
		return Unassessed, false
	}
	result := matchRanges(rec.Ranges, version)
	affected, excluded, unknown := result == Affected, result == NotAffected, result == Unassessed
	for _, ranges := range rec.AdditionalRanges {
		next := matchRanges(ranges, version)
		affected = affected || next == Affected
		excluded = excluded || next == NotAffected
		unknown = unknown || next == Unassessed
	}
	if unknown || affected && excluded {
		return Unassessed, affected && excluded
	}
	return result, false
}

func matchRanges(ranges []VersionRange, version string) Applicability {
	if len(ranges) == 0 {
		return Unassessed
	}
	if _, ok := compareVersion(version, version); !ok {
		return Unassessed
	}
	matched := false
	for _, r := range ranges {
		m, ok := r.matches(version)
		if !ok {
			return Unassessed
		}
		matched = matched || m
	}
	if matched {
		return Affected
	}
	// Stable-only ranges can leave a beta/RC in a numeric gap. That is not
	// evidence that the publisher assessed this prerelease family. Require an
	// explicit prerelease boundary for the same numeric release before using
	// absence from all ranges to conclude that it is not affected.
	v, _ := rosver.Parse(version)
	if v.Pre != "" && !hasPrereleaseEvidence(ranges, v) {
		return Unassessed
	}
	return NotAffected
}

func hasPrereleaseEvidence(ranges []VersionRange, version rosver.Version) bool {
	version.Pre = ""
	for _, r := range ranges {
		for _, bound := range []string{r.Exact, r.StartIncluding, r.StartExcluding, r.EndIncluding, r.EndExcluding} {
			v, err := rosver.Parse(bound)
			if err != nil || v.Pre == "" {
				continue
			}
			v.Pre = ""
			if rosver.Compare(v, version) == 0 {
				return true
			}
		}
	}
	return false
}
