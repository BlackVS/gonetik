package webui

import (
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/BlackVS/gonetik/internal/store/sqlite"
)

type coverageRow struct {
	sqlite.DeviceBackupCoverage
	Copies []sqlite.CopyCoverage
}

func (r coverageRow) ArtifactSummary() string {
	var kinds []string
	for _, a := range r.Artifacts {
		kinds = append(kinds, a.Type)
	}
	if len(kinds) == 0 {
		return "No backup"
	}
	return strings.Join(kinds, " · ")
}
func (r coverageRow) ScheduleSummary() string {
	if r.EffectiveSchedules == 0 {
		return "No effective schedule"
	}
	for _, status := range []string{"failed", "overdue", "backup_missing", "no_backup", "no_success", "invalid_schedule", "timing_unknown"} {
		for _, s := range r.Schedules {
			if s.Status == status {
				return status
			}
		}
	}
	return "current"
}
func (r coverageRow) CopySummary() string {
	if len(r.Copies) == 0 {
		return "Not configured"
	}
	for _, c := range r.Copies {
		if c.Status == "failed" || c.LatestState == "failed" {
			return "failed"
		}
	}
	for _, c := range r.Copies {
		if c.Status == "overdue" {
			return "overdue"
		}
	}
	for _, c := range r.Copies {
		if c.ProtectionExpired {
			return "retention_expired"
		}
	}
	for _, status := range []string{"invalid_schedule", "unverified", "never_run", "disabled", "timing_unknown", "running", "queued"} {
		for _, c := range r.Copies {
			if c.Status == status {
				return status
			}
		}
	}
	return "current"
}

type storageCoverage struct {
	ID           int64
	Name, Status string
	Enabled      bool
	CheckedAt    time.Time
}
type coverageView struct {
	Rows                                               []coverageRow
	Pager                                              pager
	Query, Search, Filter                              string
	RefreshURL, FragmentURL                            string
	CopyFailed, CopyOverdue, CopyMissing, CopyDisabled int
	Storage                                            []storageCoverage
	StorageTotal                                       int
}

func (u *ui) dashboardCoverage(r *http.Request, stats sqlite.DashboardStats) (coverageView, error) {
	v := coverageView{Search: strings.TrimSpace(r.URL.Query().Get("q")), Filter: r.URL.Query().Get("coverage")}
	if !session(r).IsAdmin() {
		v.Filter = ""
	}
	if len(v.Search) > 200 {
		v.Search = v.Search[:200]
	}
	switch v.Filter {
	case "failed", "overdue", "missing", "disabled":
	default:
		v.Filter = ""
	}
	q := url.Values{}
	if v.Search != "" {
		q.Set("q", v.Search)
	}
	if v.Filter != "" {
		q.Set("coverage", v.Filter)
	}
	copies := map[int64][]sqlite.CopyCoverage{}
	if session(r).IsAdmin() {
		var err error
		copies, err = u.Store.ExternalCopyCoverage(r.Context(), stats.CoverageAt)
		if err != nil {
			return v, err
		}
		rows, total, err := u.Store.S3Destinations(r.Context(), 25, 0)
		if err != nil {
			return v, err
		}
		v.StorageTotal = total
		for _, row := range rows {
			m, err := u.Store.S3Monitoring(r.Context(), row.ID)
			if err != nil {
				return v, err
			}
			s := storageCoverage{ID: row.ID, Name: row.Name, Enabled: m.Enabled, Status: "Not inspected"}
			if m.Latest != nil {
				s.CheckedAt = m.Latest.FinishedAt
				s.Status = "Inspection failed"
				if m.Latest.Complete && m.Latest.Failure == "" {
					s.Status = "Inspection complete"
					if m.Latest.Capacity != "ok" {
						s.Status = "Capacity: " + m.Latest.Capacity
					}
				}
				if m.Enabled && !m.NextAt.IsZero() && stats.CoverageAt.After(m.NextAt.Add(5*time.Minute)) {
					s.Status = "Inspection overdue"
				}
				if m.CertificateExpiresAt != nil && !m.CertificateExpiresAt.After(stats.CoverageAt) {
					s.Status = "Certificate expired"
				}
			}
			v.Storage = append(v.Storage, s)
		}
	}
	var matching []coverageRow
	for _, d := range stats.BackupCoverage {
		row := coverageRow{DeviceBackupCoverage: d, Copies: copies[d.DeviceID]}
		failed, overdue, missing, disabled := false, false, len(row.Copies) == 0, false
		for _, c := range row.Copies {
			failed = failed || c.Status == "failed" || c.LatestState == "failed"
			overdue = overdue || c.Status == "overdue"
			missing = missing || c.VerifiedRun == 0 || c.ProtectionExpired || c.Status == "never_run" || c.Status == "unverified" || c.Status == "invalid_schedule"
			disabled = disabled || !c.Enabled
		}
		if failed {
			v.CopyFailed++
		}
		if overdue {
			v.CopyOverdue++
		}
		if missing {
			v.CopyMissing++
		}
		if disabled {
			v.CopyDisabled++
		}
		if v.Search != "" && !strings.Contains(strings.ToLower(d.Name), strings.ToLower(v.Search)) {
			continue
		}
		if v.Filter == "failed" && !failed || v.Filter == "overdue" && !overdue || v.Filter == "missing" && !missing || v.Filter == "disabled" && !disabled {
			continue
		}
		matching = append(matching, row)
	}
	page, pageErr := strconv.Atoi(r.URL.Query().Get("page"))
	if pageErr != nil || page < 1 {
		page = 1
	}
	pages := max((len(matching)+24)/25, 1)
	if page > pages {
		page = pages
	}
	q.Set("page", strconv.Itoa(page))
	v.Query = q.Encode()
	v.RefreshURL = "/ui/?" + v.Query + "#backup-coverage"
	v.FragmentURL = "/ui/backup-coverage-fragment?" + v.Query
	v.Pager = newPagerAt("/ui/", q, page, 25, len(matching))
	start := (page - 1) * 25
	end := min(start+25, len(matching))
	v.Rows = matching[start:end]
	return v, nil
}
