package securityfeed

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
)

const MaxJSONBytes = 16 << 20

func decodeJSON(r io.Reader, out any) error {
	b, err := io.ReadAll(io.LimitReader(r, MaxJSONBytes+1))
	if err != nil {
		return err
	}
	if len(b) > MaxJSONBytes {
		return errors.New("feed exceeds JSON size limit")
	}
	d := json.NewDecoder(bytes.NewReader(b))
	if err = d.Decode(out); err != nil {
		return err
	}
	var extra any
	if err = d.Decode(&extra); err != io.EOF {
		return errors.New("feed contains trailing JSON")
	}
	return nil
}

type nvdMatch struct {
	Vulnerable            bool   `json:"vulnerable"`
	Criteria              string `json:"criteria"`
	VersionStartIncluding string `json:"versionStartIncluding"`
	VersionStartExcluding string `json:"versionStartExcluding"`
	VersionEndIncluding   string `json:"versionEndIncluding"`
	VersionEndExcluding   string `json:"versionEndExcluding"`
}
type nvdNode struct {
	Operator string            `json:"operator"`
	Negate   bool              `json:"negate"`
	Matches  []nvdMatch        `json:"cpeMatch"`
	Children []json.RawMessage `json:"children"`
}

// NVDPage retains pagination metadata: the caller may publish only once all
// pages have been successfully retrieved and checked for a consistent count.
type NVDPage struct {
	Snapshot
	Total, Start, Count int
}

func ParseNVD(r io.Reader, at time.Time) (NVDPage, error) {
	var doc struct {
		Format          string `json:"format"`
		Version         string `json:"version"`
		Total           int    `json:"totalResults"`
		Start           int    `json:"startIndex"`
		Count           int    `json:"resultsPerPage"`
		Vulnerabilities []struct {
			CVE struct {
				ID           string                         `json:"id"`
				Status       string                         `json:"vulnStatus"`
				Published    string                         `json:"published"`
				Modified     string                         `json:"lastModified"`
				Descriptions []struct{ Lang, Value string } `json:"descriptions"`
				Metrics      map[string][]struct {
					CVSSData struct {
						BaseSeverity string `json:"baseSeverity"`
					} `json:"cvssData"`
					BaseSeverity string `json:"baseSeverity"`
				} `json:"metrics"`
				Configurations []struct {
					Operator string
					Negate   bool
					Nodes    []nvdNode
				} `json:"configurations"`
			} `json:"cve"`
		} `json:"vulnerabilities"`
	}
	if err := decodeJSON(r, &doc); err != nil {
		return NVDPage{}, err
	}
	if doc.Format != "NVD_CVE" || doc.Version != "2.0" || at.IsZero() || doc.Total < 0 || doc.Total > 10000 || doc.Start < 0 || doc.Count < 0 || doc.Start > doc.Total || len(doc.Vulnerabilities) > 2000 || doc.Count != len(doc.Vulnerabilities) || doc.Start+doc.Count > doc.Total {
		return NVDPage{}, errors.New("invalid NVD pagination")
	}
	out := NVDPage{Snapshot: Snapshot{ParserVersion: ParserVersion("nvd"), Format: 1, Source: "nvd", FetchedAt: at.UTC()}, Total: doc.Total, Start: doc.Start, Count: doc.Count}
	seen := map[string]bool{}
	for _, v := range doc.Vulnerabilities {
		c := v.CVE
		if cveID.FindString(c.ID) != c.ID || c.ID == "" || seen[c.ID] {
			return NVDPage{}, errors.New("invalid or duplicate CVE identity")
		}
		seen[c.ID] = true
		rec := Record{Source: "nvd", ID: c.ID, CVEReferences: []string{c.ID}, Title: c.ID, URL: "https://nvd.nist.gov/vuln/detail/" + c.ID, Withdrawn: c.Status == "Rejected", ApplicabilityComplete: len(c.Configurations) > 0}
		rec.ApplicabilityAbsent = len(c.Configurations) == 0
		severityRank := map[string]int{"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
		for _, name := range []string{"cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"} {
			for _, metric := range c.Metrics[name] {
				severity := metric.CVSSData.BaseSeverity
				if severity == "" {
					severity = metric.BaseSeverity
				}
				if severityRank[severity] > severityRank[rec.Severity] {
					rec.Severity = severity
				}
			}
		}
		for _, d := range c.Descriptions {
			if d.Lang == "en" {
				rec.Description = d.Value
				break
			}
		}
		if len(rec.Description) > maxTextBytes {
			return NVDPage{}, errors.New("NVD description exceeds limit")
		}
		var err error
		if rec.Published, err = parseNVDTime(c.Published); err != nil {
			return NVDPage{}, err
		}
		if rec.Modified, err = parseNVDTime(c.Modified); err != nil {
			return NVDPage{}, err
		}
		for _, cfg := range c.Configurations {
			if cfg.Negate || cfg.Operator != "" && cfg.Operator != "OR" || len(cfg.Nodes) == 0 || cfg.Operator == "" && len(cfg.Nodes) > 1 {
				rec.ApplicabilityComplete = false
			}
			for _, node := range cfg.Nodes {
				if node.Negate || node.Operator != "OR" || len(node.Children) > 0 || len(node.Matches) == 0 {
					rec.ApplicabilityComplete = false
				}
				for _, m := range node.Matches {
					p := strings.Split(m.Criteria, ":")
					if len(p) != 13 || p[0] != "cpe" || p[1] != "2.3" || p[2] != "o" || p[3] != "mikrotik" || p[4] != "routeros" || !m.Vulnerable {
						rec.ApplicabilityComplete = false
						continue
					}
					for _, qualifier := range p[6:] {
						if qualifier != "*" {
							rec.ApplicabilityComplete = false
						}
					}
					rng := VersionRange{StartIncluding: m.VersionStartIncluding, StartExcluding: m.VersionStartExcluding, EndIncluding: m.VersionEndIncluding, EndExcluding: m.VersionEndExcluding}
					if p[5] != "*" {
						rng.Exact = p[5]
					}
					rec.Ranges = append(rec.Ranges, rng)
				}
			}
		}
		rec.classifyApplicability()
		// NVD configurations are alternative applicability expressions.
		conditions := append(c.Configurations[:0:0], c.Configurations...)
		for i := range conditions {
			if conditions[i].Operator == "" && len(conditions[i].Nodes) == 1 {
				conditions[i].Operator = "OR"
			}
		}
		rec.ConditionsDigest = conditionsDigest(struct {
			Operator string
			Nodes    any
		}{"OR", conditions})
		if rec.EvidenceStatus() == EvidenceDeclined {
			rec.ApplicabilityReason = "The NVD configuration includes a product identity, qualifier, or logical condition that this parser cannot fully evaluate."
			rec.ConditionDetails = conditionDetails(c.Configurations)
		}
		out.Records = append(out.Records, rec)
	}
	return out, nil
}

func parseNVDTime(s string) (time.Time, error) {
	for _, layout := range []string{time.RFC3339Nano, "2006-01-02T15:04:05.999999999"} {
		if t, e := time.Parse(layout, s); e == nil {
			return t.UTC(), nil
		}
	}
	return time.Time{}, fmt.Errorf("unsupported NVD timestamp")
}

// ParseKEV returns CVE identifiers, not affected-version evidence. An absent
// identifier is not proof that exploitation has never occurred.
func ParseKEV(r io.Reader) (map[string]bool, error) {
	var doc struct {
		CatalogVersion  string
		Count           int
		Vulnerabilities []struct {
			CVEID string `json:"cveID"`
		}
	}
	if err := decodeJSON(r, &doc); err != nil {
		return nil, err
	}
	if doc.CatalogVersion == "" || doc.Count != len(doc.Vulnerabilities) || doc.Count > 20000 {
		return nil, errors.New("invalid KEV catalog")
	}
	out := map[string]bool{}
	for _, v := range doc.Vulnerabilities {
		if v.CVEID == "" || cveID.FindString(v.CVEID) != v.CVEID || out[v.CVEID] {
			return nil, errors.New("invalid or duplicate KEV identity")
		}
		out[v.CVEID] = true
	}
	return out, nil
}
