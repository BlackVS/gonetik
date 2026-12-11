package jobs

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"
	"unicode/utf8"
)

// SecurityQuery selects bounded views of the same cached assessment.
type SecurityQuery struct {
	View     string `json:"view,omitempty"`
	Offset   int    `json:"offset,omitempty"`
	Snapshot string `json:"snapshot,omitempty"`
	Index    int    `json:"index,omitempty"`
}

var ErrSecurityQuery = errors.New("invalid Security view or offset")
var ErrSecurityChanged = errors.New("Security evidence changed; restart from the summary")

const SecurityResponseLimit = 128 * 1024
const securityPageSize = 20
const securityChunkSize = 8192

// SecurityConsumerReport never includes an unbounded publisher body. Detail
// chunks are JSON text, not instructions, and must be concatenated before parsing.
type SecurityConsumerReport struct {
	DeviceSecurityReport
	Snapshot                       string         `json:"snapshot"`
	View                           string         `json:"view"`
	Total                          int            `json:"total"`
	NextOffset                     *int           `json:"next_offset,omitempty"`
	Items                          []SecurityItem `json:"items,omitempty"`
	Detail                         string         `json:"detail,omitempty"`
	DetailEncoding                 string         `json:"detail_encoding,omitempty"`
	UntrustedEvidence              bool           `json:"untrusted_evidence"`
	FindingCount                   int            `json:"finding_count"`
	ReleaseNoteCount               int            `json:"release_note_count"`
	ConfigurationComplete          bool           `json:"configuration_complete"`
	ConfigurationIncomplete        []string       `json:"configuration_incomplete,omitempty"`
	ConfigurationAssessed          bool           `json:"configuration_assessed"`
	ConfigurationFindingCount      int            `json:"configuration_finding_count"`
	ConfigurationAcknowledgedCount int            `json:"configuration_acknowledged_count"`
}

type SecurityItem struct {
	ManualVerdict    string `json:"manual_verdict,omitempty"`
	Index            int    `json:"index"`
	Source           string `json:"source"`
	ID               string `json:"id"`
	Title            string `json:"title"`
	PreviewTruncated bool   `json:"preview_truncated"`
	Applicability    string `json:"applicability,omitempty"`
	Fresh            bool   `json:"fresh"`
	Conflict         bool   `json:"conflict"`
	Declined         bool   `json:"declined"`
	Unavailable      bool   `json:"unavailable"`
	KnownExploited   bool   `json:"known_exploited"`
}

func securityPreview(s string) string {
	if len(s) <= 256 {
		return s
	}
	n := 256
	for !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// ConsumerView limits serialized output independently of publisher text size.
// The digest excludes only evaluation time; changed evidence, inventory or
// freshness invalidates continuations rather than silently skipping findings.
func (r DeviceSecurityReport) ConsumerView(q SecurityQuery) (SecurityConsumerReport, error) {
	var out SecurityConsumerReport
	if q.View == "" {
		q.View = "summary"
	}
	if q.Offset < 0 || q.Index < 0 {
		return out, ErrSecurityQuery
	}
	stable := r
	stable.CheckedAt = time.Time{}
	h := sha256.New()
	if err := json.NewEncoder(h).Encode(stable); err != nil {
		return out, err
	}
	digest := hex.EncodeToString(h.Sum(nil))
	if q.Snapshot != "" && q.Snapshot != digest {
		return out, ErrSecurityChanged
	}
	if (q.Offset > 0 || q.View == "finding" || q.View == "release_note") && q.Snapshot == "" {
		return out, ErrSecurityQuery
	}
	summary := r
	summary.Findings, summary.ReleaseNotes, summary.Resolved = nil, nil, nil
	summary.Context.Configuration = nil
	out = SecurityConsumerReport{DeviceSecurityReport: summary, Snapshot: digest, View: q.View, UntrustedEvidence: true, FindingCount: len(r.Findings), ReleaseNoteCount: len(r.ReleaseNotes)}
	if r.Context.Configuration != nil {
		out.ConfigurationAssessed = true
		out.ConfigurationComplete = len(r.Context.Configuration.Incomplete) == 0
		out.ConfigurationIncomplete = append([]string(nil), r.Context.Configuration.Incomplete...)
		out.ConfigurationFindingCount = len(r.Context.Configuration.Findings)
		out.ConfigurationAcknowledgedCount = len(r.Context.Configuration.Acknowledged)
	}
	switch q.View {
	case "summary":
		if q.Offset != 0 || q.Index != 0 {
			return out, ErrSecurityQuery
		}
	case "findings", "release_notes":
		if q.Index != 0 {
			return out, ErrSecurityQuery
		}
		total := len(r.Findings)
		if q.View == "release_notes" {
			total = len(r.ReleaseNotes)
		}
		out.Total = total
		if q.Offset > total {
			return out, ErrSecurityQuery
		}
		end := min(q.Offset+securityPageSize, total)
		for i := q.Offset; i < end; i++ {
			item := SecurityItem{Index: i}
			var source, id, title string
			if q.View == "findings" {
				f := r.Findings[i]
				if f.ManualDecision != nil {
					item.ManualVerdict = f.ManualDecision.Verdict
				}
				source, id, title = f.Record.Source, f.Record.ID, f.Record.Title
				item.Applicability, item.Fresh, item.Conflict, item.Declined, item.Unavailable, item.KnownExploited = string(f.Applicability), f.Fresh, f.Conflict, f.Declined, f.Unavailable, f.Record.KnownExploited
			} else {
				rec := r.ReleaseNotes[i]
				source, id, title = rec.Source, rec.ID, rec.Title
			}
			item.Source, item.ID, item.Title = securityPreview(source), securityPreview(id), securityPreview(title)
			item.PreviewTruncated = item.Source != source || item.ID != id || item.Title != title
			out.Items = append(out.Items, item)
		}
		if end < total {
			out.NextOffset = &end
		}
	case "finding", "release_note":
		var value any
		if q.View == "finding" {
			if q.Index >= len(r.Findings) {
				return out, ErrSecurityQuery
			}
			value = r.Findings[q.Index]
		} else {
			if q.Index >= len(r.ReleaseNotes) {
				return out, ErrSecurityQuery
			}
			value = r.ReleaseNotes[q.Index]
		}
		body, err := json.Marshal(value)
		if err != nil {
			return out, err
		}
		out.Total, out.DetailEncoding = len(body), "json-text; offsets are UTF-8 bytes"
		if q.Offset > len(body) || (q.Offset < len(body) && !utf8.RuneStart(body[q.Offset])) {
			return out, ErrSecurityQuery
		}
		end := min(q.Offset+securityChunkSize, len(body))
		for end < len(body) && !utf8.RuneStart(body[end]) {
			end--
		}
		out.Detail = string(body[q.Offset:end])
		if end < len(body) {
			out.NextOffset = &end
		}
	default:
		return out, ErrSecurityQuery
	}
	body, err := json.Marshal(out)
	if err != nil {
		return out, err
	}
	if len(body) > SecurityResponseLimit {
		return SecurityConsumerReport{}, errors.New("Security metadata exceeds response limit")
	}
	return out, nil
}
