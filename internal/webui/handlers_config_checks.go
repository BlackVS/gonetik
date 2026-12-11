package webui

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"time"

	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/jobs"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
)

type configChecksData struct {
	Rows           []sqlite.ConfigCheckRow
	Counts         map[string]int
	Page           int
	Filter, Search string
	Pager          pager
}

func (u *ui) configChecksPage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	filter := r.URL.Query().Get("filter")
	if filter == "" {
		filter = "attention"
	}
	if filter != "attention" && filter != "all" && filter != "high" && filter != "warnings" && filter != "clean" && filter != "unavailable" {
		u.fail(w, r, 400, "Invalid config checks filter.")
		return
	}
	q := r.URL.Query().Get("q")
	if len(q) > 128 {
		u.fail(w, r, 400, "Search is too long.")
		return
	}
	limit, offset, p := pageWindow(r, 25)
	at := time.Now()
	rows, total, err := u.Store.ConfigChecksPage(r.Context(), filter, q, at, limit, offset)
	if err != nil {
		u.fail(w, r, 500, "Cannot read config checks.")
		return
	}
	counts, err := u.Store.ConfigCheckCounts(r.Context(), at)
	if err != nil {
		u.fail(w, r, 500, "Cannot read config check totals.")
		return
	}
	u.render(w, r, "config-checks", u.newPage(r, "Config checks", configChecksData{Rows: rows, Counts: counts, Page: p, Filter: filter, Search: q, Pager: newPagerAt(r.URL.Path, r.URL.Query(), p, 25, total)}))
}

type configCheckDetail struct {
	auditTabData
	BackURL, PageURL, ActionURL                   string
	CheckedAt, SnapshotTakenAt, SnapshotCheckedAt time.Time
	Stale                                         bool
	AttemptAt                                     time.Time
	AttemptMessage                                string
	CapturedVersion                               string
	CanCheck                                      bool
	Context                                       url.Values
}

func (u *ui) configCheckPage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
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
	c, err := u.Store.ConfigCheck(r.Context(), id)
	if err != nil {
		u.fail(w, r, 500, "Cannot read config check.")
		return
	}
	pageURL := fmt.Sprintf("/ui/security/config-checks/%d", id)
	suffix := configChecksContext(r)
	data := configCheckDetail{BackURL: "/ui/security/config-checks" + suffix, PageURL: pageURL + suffix, ActionURL: pageURL + "/run" + suffix, auditTabData: auditTabData{Device: dev, NoSnapshot: true}, Stale: true, Context: r.URL.Query()}
	snapshotID, readErr := u.Store.LatestCollectedSnapshot(r.Context(), id)
	if readErr != nil {
		u.fail(w, r, 500, "Cannot read configuration provenance.")
		return
	}
	if snapshotID != 0 {
		meta, err := u.Store.GetSnapshotMeta(r.Context(), snapshotID)
		if err != nil {
			u.fail(w, r, 500, "Cannot read configuration provenance.")
			return
		}
		data.CapturedVersion = meta.OSVersion
		data.CanCheck = jobs.ConfigVersionsMatch(meta.OSVersion, dev.OSVersion)
	}
	data.AttemptAt, data.AttemptMessage, err = u.Store.ConfigCheckAttempt(r.Context(), id)
	if err != nil {
		u.fail(w, r, 500, "Cannot read latest check attempt.")
		return
	}
	if c != nil {
		var rep jobs.ConfigAuditReport
		if err = json.Unmarshal(c.Report, &rep); err != nil {
			u.fail(w, r, 500, "Cannot read config check result.")
			return
		}
		rev, err := u.Store.ConfigCheckRevision(r.Context(), id)
		if err != nil {
			u.fail(w, r, 500, "Cannot read config check inputs.")
			return
		}
		data.auditTabData = auditReportView(dev, rep)
		data.NoSnapshot = rep.SnapshotID == 0
		data.CheckedAt = c.CheckedAt
		data.SnapshotTakenAt = rep.SnapshotTakenAt
		data.SnapshotCheckedAt = rep.SnapshotCheckedAt
		at := time.Now()
		data.Stale = !c.Complete || c.Revision != rev || c.RulesVersion != sqlite.ConfigCheckRulesVersion || !at.Before(c.ValidUntil) || c.CheckedAt.After(at)
		if !data.AttemptAt.Before(c.CheckedAt) && data.AttemptMessage != "" {
			data.Stale = true
		} else {
			data.AttemptMessage = ""
		}
		if data.Stale {
			data.OK = false
		}
	}
	u.render(w, r, "config-check", u.newPage(r, "Config checks: "+dev.Name, data))
}

func (u *ui) configCheckRun(w http.ResponseWriter, r *http.Request) {
	if !u.needAdmin(w, r) || !u.needEngine(w, r) {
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
	if _, ok := u.confirmed(w, r, "config-check-run", fmt.Sprintf("Check the stored configuration of %q?", dev.Name), "This queues the complete offline config audit. It does not contact or modify the router. Existing notification settings apply."); !ok {
		return
	}
	run, added, err := u.Engine.Enqueue(r.Context(), domain.JobConfigAudit, id, 0)
	if err != nil {
		u.fail(w, r, 500, "Cannot queue config check.")
		return
	}
	u.audit(r, "config_check.enqueue", id, fmt.Sprintf("run=%d added=%t", run, added))
	u.flash(w, r, fmt.Sprintf("/ui/security/config-checks/%d", id)+configChecksContext(r), fmt.Sprintf("Config check run #%d is queued or already pending. Follow Tasks / Jobs, then refresh this result.", run))
}

func configChecksContext(r *http.Request) string {
	v := url.Values{}
	for _, key := range []string{"filter", "q", "page"} {
		if value := r.FormValue(key); value != "" {
			v.Set(key, value)
		}
	}
	if len(v) == 0 {
		return ""
	}
	return "?" + v.Encode()
}
