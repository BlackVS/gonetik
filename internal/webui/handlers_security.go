package webui

import (
	"encoding/json"
	"net/http"
	"time"

	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/jobs"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
)

type securityRow struct {
	ManualApplicable, ManualNotApplicable int
	Device                                domain.Device
	Report                                *jobs.DeviceSecurityReport
	Stale                                 bool
}

type securityPageData struct {
	Rows    []securityRow
	Pager   pager
	Sources []securitySourceRow
	Refresh *domain.JobRun
	Counts  sqlite.SecurityCounts
	Filter  string
}

func (u *ui) securityPage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	limit, offset, pageN := pageWindow(r, 25)
	filter := r.URL.Query().Get("filter")
	if filter != "" && filter != "affected" && filter != "assessment" && filter != "recheck" && filter != "conflicts" && filter != "unsupported" && filter != "unavailable" {
		u.fail(w, r, 400, "Unknown security filter.")
		return
	}
	devices, total, err := u.Store.SecurityDevicesPage(r.Context(), filter, time.Now(), limit, offset)
	if err != nil {
		u.fail(w, r, 500, "Cannot read security inventory.")
		return
	}
	sources, err := u.Store.SecurityFeeds(r.Context())
	if err != nil {
		u.fail(w, r, 500, "Cannot read security sources.")
		return
	}
	for i := range sources {
		if sources[i].LastError != "" {
			continue
		}
		fetched, err := time.Parse(time.RFC3339Nano, sources[i].FetchedAt)
		if err != nil {
			sources[i].LastError = "No successful refresh recorded."
		} else if time.Since(fetched) > 24*time.Hour {
			sources[i].LastError = "Cached source is older than 24 hours. Run a Security check to refresh."
		}
	}
	d := securityPageData{Filter: filter, Pager: newPagerAt("/ui/security", r.URL.Query(), pageN, 25, total)}
	for _, source := range sources {
		d.Sources = append(d.Sources, securitySourceView(source))
	}
	if session(r).IsAdmin() {
		d.Refresh, err = u.Store.LatestSecurityRefresh(r.Context())
		if err != nil {
			u.fail(w, r, 500, "Cannot read source refresh status.")
			return
		}
	}
	d.Counts, err = u.Store.SecurityCounts(r.Context(), time.Now())
	if err != nil {
		u.fail(w, r, 500, "Cannot read security counts.")
		return
	}
	for _, dev := range devices {
		row := securityRow{Device: dev}
		row.ManualApplicable, row.ManualNotApplicable, err = u.Store.SecurityDecisionCounts(r.Context(), dev.ID)
		if err != nil {
			u.fail(w, r, 500, "Cannot read operator decisions.")
			return
		}
		body, err := u.Store.SecurityCheck(r.Context(), dev.ID)
		if err != nil {
			u.fail(w, r, 500, "Cannot read security assessment.")
			return
		}
		if len(body) > 0 {
			var report jobs.DeviceSecurityReport
			if json.Unmarshal(body, &report) != nil {
				u.fail(w, r, 500, "Cannot read security assessment.")
				return
			}
			row.Report = &report
			row.Stale = report.TriageVersion != sqlite.SecurityTriageVersion || !report.SourcesHealthy || !report.EvidenceClassified || !report.VersionKnown || report.Version != dev.OSVersion || time.Since(report.CheckedAt) > 24*time.Hour || report.CheckedAt.After(time.Now().Add(5*time.Minute))
		}
		d.Rows = append(d.Rows, row)
	}
	u.render(w, r, "security", u.newPage(r, "Security", d))
}

type securityDeviceData struct {
	Page     int
	Device   domain.Device
	Report   jobs.DeviceSecurityReport
	Findings []jobs.SecurityFinding
	Pager    pager
}

func (u *ui) securityDevice(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !u.needEngine(w, r) {
		return
	}
	id, err := pathID(r)
	if err != nil {
		u.fail(w, r, 400, "Invalid device.")
		return
	}
	dev, err := u.Store.GetDevice(r.Context(), id)
	if err != nil {
		u.fail(w, r, 404, "Device not found.")
		return
	}
	report, err := u.Engine.DeviceSecurity(r.Context(), id)
	if err != nil {
		u.fail(w, r, 500, "Cannot assess cached security evidence.")
		return
	}
	limit, offset, pageN := pageWindow(r, 25)
	total := len(report.Findings)
	if offset > total {
		offset = total
	}
	end := offset + limit
	if end > total {
		end = total
	}
	d := securityDeviceData{Page: pageN, Device: dev, Report: report, Findings: report.Findings[offset:end], Pager: newPagerAt(r.URL.Path, r.URL.Query(), pageN, 25, total)}
	u.render(w, r, "security-device", u.newPage(r, "Security: "+dev.Name, d))
}
