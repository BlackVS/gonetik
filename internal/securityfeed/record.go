// Package securityfeed normalizes external security evidence. It does not infer
// affected versions from prose or execute content supplied by a publisher.
package securityfeed

import "time"

type EvidenceState string

const (
	EvidenceSupported   EvidenceState = "supported"
	EvidenceAbsent      EvidenceState = "absent"
	EvidenceDeclined    EvidenceState = "declined"
	EvidenceUnavailable EvidenceState = "unavailable"
)

// Record is a source observation, not a verdict about a device. ID is stable
// within Source and remains unchanged when a CVE is subsequently assigned.
// CVE references found in prose are candidates for correlation, not proof that
// two observations describe the same issue.
type Record struct {
	// ConditionsDigest covers complete structured conditions before bounded
	// display diagnostics. Legacy caches without it cannot bind new decisions.
	ConditionsDigest    string         `json:"conditions_digest,omitempty"`
	ApplicabilityReason string         `json:"applicability_reason,omitempty"`
	ConditionDetails    string         `json:"condition_details,omitempty"`
	ApplicabilityState  EvidenceState  `json:"applicability_state,omitempty"`
	Source              string         `json:"source"`
	ID                  string         `json:"id"`
	CVEReferences       []string       `json:"cve_references,omitempty"`
	Title               string         `json:"title"`
	URL                 string         `json:"url"`
	Description         string         `json:"description,omitempty"`
	Published           time.Time      `json:"published,omitempty"`
	Modified            time.Time      `json:"modified,omitempty"`
	Withdrawn           bool           `json:"withdrawn,omitempty"`
	Severity            string         `json:"severity,omitempty"`
	FixedReleases       []FixedRelease `json:"fixed_releases,omitempty"`
	KnownExploited      bool           `json:"known_exploited,omitempty"`
	Ranges              []VersionRange `json:"ranges,omitempty"`

	// AdditionalRanges holds complete alternative representations from the same
	// publisher. Every set must agree for the assessed version.
	AdditionalRanges [][]VersionRange `json:"additional_ranges,omitempty"`

	ApplicabilityComplete bool `json:"applicability_complete"`
	// Explicitly absent conditions are context. Missing metadata in an older
	// structured-source cache is conservative until the next refresh.
	ApplicabilityAbsent bool `json:"applicability_absent,omitempty"`
	// Description is untrusted publisher text, potentially containing markup.
	// Consumers must escape it; it must never become template.HTML.
}

// Snapshot separates retrieval time from the publication dates of its records.
// A recent successful fetch of an old announcement is not a new advisory.
// ParserVersion changes only when normalized evidence semantics change.
// Bump the affected source when a parser change must invalidate stored results.
func ParserVersion(source string) int {
	if source == "cve-program" {
		return 5
	}
	if source == "nvd" {
		return 3
	}
	return 1
}

type Snapshot struct {
	ParserVersion int       `json:"parser_version,omitempty"`
	Format        int       `json:"format"`
	Source        string    `json:"source"`
	FetchedAt     time.Time `json:"fetched_at"`
	Records       []Record  `json:"records"`
}

// NeedsApplicabilityRefresh identifies CNA caches written before explicit
// evidence classification. Their old completeness flags cannot be trusted.
func (s Snapshot) NeedsApplicabilityRefresh() bool {
	if s.ParserVersion < ParserVersion(s.Source) {
		return true
	}
	if s.Source != "cve-program" {
		return false
	}
	for _, r := range s.Records {
		if r.ApplicabilityState == "" {
			return true
		}
	}
	return false
}

const ApplicabilityRefreshNotice = "Cached evidence has not been processed by the current parser. Run a Security check or refresh sources now; failed attempts preserve the old evidence."

// EvidenceStatus keeps old CNA caches conservative: earlier parsers discarded
// qualifiers, so neither their completeness nor absence flags prove applicability.
func (r Record) EvidenceStatus() EvidenceState {
	if r.ApplicabilityState != "" {
		switch r.ApplicabilityState {
		case EvidenceSupported, EvidenceAbsent, EvidenceDeclined, EvidenceUnavailable:
			return r.ApplicabilityState
		default:
			return EvidenceUnavailable
		}
	}
	if r.Source == "cve-program" {
		return EvidenceUnavailable
	}
	if r.ApplicabilityComplete && len(r.Ranges) > 0 {
		return EvidenceSupported
	}
	if len(r.Ranges) > 0 {
		return EvidenceDeclined
	}
	if r.ApplicabilityAbsent || r.Source != "nvd" {
		return EvidenceAbsent
	}
	return EvidenceDeclined
}

func (r *Record) classifyApplicability() {
	r.ApplicabilityState = EvidenceDeclined
	if r.ApplicabilityComplete && len(r.Ranges) > 0 {
		r.ApplicabilityState = EvidenceSupported
	} else if r.ApplicabilityAbsent {
		r.ApplicabilityState = EvidenceAbsent
	}
}
