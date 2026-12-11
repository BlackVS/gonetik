package securityfeed

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"sort"
	"strings"
	"time"
)

// ParseCVE accepts the CNA's structured RouterOS ranges. Supplemental ADP
// enrichment and prose are retained upstream, not silently promoted to CNA
// applicability. Unsupported status changes or product qualifiers stay unknown.
func ParseCVE(r io.Reader, expectedID string) (Record, error) {
	var doc struct {
		DataType    string
		DataVersion string
		CVEMetadata struct{ CVEID, State, DatePublished, DateUpdated string }
		Containers  struct {
			CNA struct {
				CPEApplicability []json.RawMessage
				Configurations   json.RawMessage
				Title            string
				Descriptions     []struct{ Lang, Value string }
				Affected         []struct {
					Vendor, Product, DefaultStatus               string
					Platforms, Modules                           []string
					CPEs, ProgramFiles                           []string
					ProgramRoutines                              []json.RawMessage
					PackageName, PackageURL, CollectionURL, Repo string
					Versions                                     []struct {
						Version, Status, VersionType string
						LessThan, LessThanOrEqual    json.RawMessage
						Changes                      []struct{ At, Status string }
					}
				}
			}
			ADP []struct {
				Affected         []json.RawMessage
				CPEApplicability []json.RawMessage
				Configurations   json.RawMessage
			}
		}
	}
	if err := decodeJSON(r, &doc); err != nil {
		return Record{}, err
	}
	m := doc.CVEMetadata
	if doc.DataType != "CVE_RECORD" || doc.DataVersion != "5.0" && doc.DataVersion != "5.1" && doc.DataVersion != "5.2" || m.CVEID != expectedID || cveID.FindString(m.CVEID) != m.CVEID || m.CVEID == "" || m.State != "PUBLISHED" && m.State != "REJECTED" {
		return Record{}, errors.New("unsupported CVE record")
	}
	rec := Record{Source: "cve-program", ID: m.CVEID, CVEReferences: []string{m.CVEID}, Title: doc.Containers.CNA.Title, URL: "https://www.cve.org/CVERecord?id=" + m.CVEID, Withdrawn: m.State == "REJECTED"}
	if rec.Title == "" {
		rec.Title = m.CVEID
	}
	var err error
	if m.DatePublished != "" {
		rec.Published, err = time.Parse(time.RFC3339Nano, m.DatePublished)
		if err != nil {
			return Record{}, errors.New("invalid CVE publication date")
		}
	}
	if m.DateUpdated != "" {
		rec.Modified, err = time.Parse(time.RFC3339Nano, m.DateUpdated)
		if err != nil {
			return Record{}, errors.New("invalid CVE modification date")
		}
	}
	for _, d := range doc.Containers.CNA.Descriptions {
		if d.Lang == "en" {
			rec.Description = d.Value
			break
		}
	}
	if len(rec.Title) > 4096 || len(rec.Description) > maxTextBytes {
		return Record{}, errors.New("CVE text exceeds limit")
	}
	rec.ApplicabilityComplete = len(doc.Containers.CNA.Affected) > 0
	rec.ApplicabilityAbsent = true
	for _, p := range doc.Containers.CNA.Affected {
		// Some CNA records contain only n/a placeholders; these supply no
		// conditions. Real product/version data, even unsupported, is different.
		placeholder := func(s string) bool { return s == "" || strings.EqualFold(s, "n/a") }
		qualified := len(p.CPEs) > 0 || len(p.ProgramFiles) > 0 || len(p.ProgramRoutines) > 0 || p.PackageName != "" || p.PackageURL != "" || p.CollectionURL != "" || p.Repo != ""
		empty := !qualified && placeholder(p.Vendor) && placeholder(p.Product) && p.DefaultStatus == "" && len(p.Platforms) == 0 && len(p.Modules) == 0
		for _, v := range p.Versions {
			empty = empty && placeholder(v.Version) && v.VersionType == "" && len(v.LessThan) == 0 && len(v.LessThanOrEqual) == 0 && len(v.Changes) == 0
		}
		rec.ApplicabilityAbsent = rec.ApplicabilityAbsent && empty
		if qualified || !strings.EqualFold(p.Vendor, "mikrotik") || !strings.EqualFold(p.Product, "routeros") || p.DefaultStatus != "unaffected" || len(p.Platforms) > 0 || len(p.Modules) > 0 || len(p.Versions) == 0 {
			rec.ApplicabilityComplete = false
			continue
		}
		for _, v := range p.Versions {
			_, validVersion := compareVersion(v.Version, v.Version)
			lessThan, validLT := optionalVersionBound(v.LessThan)
			lessThanOrEqual, validLTE := optionalVersionBound(v.LessThanOrEqual)
			if !validVersion || !validLT || !validLTE || v.Status != "affected" || len(v.Changes) > 0 || lessThan != "" && lessThanOrEqual != "" {
				rec.ApplicabilityComplete = false
				continue
			}
			rng := VersionRange{}
			if lessThan == "" && lessThanOrEqual == "" {
				rng.Exact = v.Version
			} else {
				if v.VersionType != "custom" && v.VersionType != "semver" {
					rec.ApplicabilityComplete = false
					continue
				}
				rng.StartIncluding = v.Version
				rng.EndExcluding = lessThan
				rng.EndIncluding = lessThanOrEqual
			}
			rec.Ranges = append(rec.Ranges, rng)
		}
	}
	// Supplemental structured conditions are not silently promoted to CNA
	// ranges, nor discarded as context. Prose configurations also constrain use.
	constrained := meaningfulJSON(doc.Containers.CNA.Configurations)
	if cpe := doc.Containers.CNA.CPEApplicability; len(cpe) > 0 {
		rec.ApplicabilityAbsent = false
		var supported bool
		rec.AdditionalRanges, supported = parseCNACPE(cpe)
		if !supported {
			constrained = true
			rec.ApplicabilityReason = "The CNA CPE conditions contain unsupported constraints. Neither representation is selected as authoritative."
		}
		rec.ConditionDetails = conditionDetails(cpe)
	}
	var applicabilityADP []any
	for _, adp := range doc.Containers.ADP {
		if len(adp.Affected) > 0 || len(adp.CPEApplicability) > 0 || meaningfulJSON(adp.Configurations) {
			constrained = true
			applicabilityADP = append(applicabilityADP, adp)
		}
	}
	if constrained {
		rec.ApplicabilityComplete = false
		rec.ApplicabilityAbsent = false
	}
	rec.classifyApplicability()
	rec.ConditionsDigest = conditionsDigest(struct {
		Affected         any
		CPEApplicability any
		Configurations   any
		ADP              any
	}{doc.Containers.CNA.Affected, doc.Containers.CNA.CPEApplicability, doc.Containers.CNA.Configurations, applicabilityADP})
	if rec.EvidenceStatus() == EvidenceDeclined && rec.ApplicabilityReason == "" {
		rec.ApplicabilityReason = "The CVE record contains product, version, or supplemental conditions that this parser cannot fully evaluate."
		rec.ConditionDetails = conditionDetails(struct {
			Affected         any
			CPEApplicability any
			Configurations   any
			ADP              any
		}{doc.Containers.CNA.Affected, doc.Containers.CNA.CPEApplicability, doc.Containers.CNA.Configurations, doc.Containers.ADP})
	}
	return rec, nil
}

// CVEProgram retrieves only validated identifiers discovered from the public
// feeds. It does not scrape the CVE search UI or send inventory to a service.
func (c Client) CVEProgram(ctx context.Context, ids []string) (Snapshot, error) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	unique := map[string]bool{}
	for _, id := range ids {
		if id == "" || cveID.FindString(id) != id || len(id) > 32 {
			return Snapshot{}, errors.New("invalid CVE identifier")
		}
		unique[id] = true
	}
	if len(unique) > 300 {
		return Snapshot{}, errors.New("CVE candidate limit exceeded")
	}
	ordered := make([]string, 0, len(unique))
	for id := range unique {
		ordered = append(ordered, id)
	}
	sort.Strings(ordered)
	out := Snapshot{ParserVersion: ParserVersion("cve-program"), Format: 1, Source: "cve-program", FetchedAt: time.Now().UTC()}
	for _, id := range ordered {
		parts := strings.Split(id, "-")
		number := parts[2]
		group := "0xxx"
		if len(number) > 3 {
			group = number[:len(number)-3] + "xxx"
		}
		endpoint := "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/" + parts[1] + "/" + group + "/" + id + ".json"
		var rec Record
		err := c.get(ctx, endpoint, func(r io.Reader) error { var err error; rec, err = ParseCVE(r, id); return err })
		var status sourceHTTPError
		if errors.As(err, &status) && status == 404 {
			// A vendor can mention a reserved identifier before its public record
			// appears. Keep the identity visible and explicitly unassessed.
			rec = Record{ApplicabilityState: EvidenceUnavailable, Source: "cve-program", ID: id, Title: id, URL: "https://www.cve.org/CVERecord?id=" + id, Description: "The official CVE record was not available at refresh time.", CVEReferences: []string{id}}
			err = nil
		}
		if err != nil {
			return Snapshot{}, err
		}
		out.Records = append(out.Records, rec)
	}
	return out, nil
}

func meaningfulJSON(v json.RawMessage) bool {
	return len(v) > 0 && string(v) != "null" && string(v) != "[]" && string(v) != "{}"
}
