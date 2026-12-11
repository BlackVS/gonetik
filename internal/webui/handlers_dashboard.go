package webui

import (
	"net/http"
	"time"

	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
)

type dashboardData struct {
	Stats    sqlite.DashboardStats
	Coverage coverageView
	Security sqlite.SecurityCounts
	runsView
}

func (u *ui) backupCoverageFragment(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	at := time.Now()
	coverage, err := u.Store.BackupCoverage(r.Context(), at)
	if err != nil {
		u.fail(w, r, http.StatusInternalServerError, "storage error")
		return
	}
	d := dashboardData{Stats: sqlite.DashboardStats{BackupCoverage: coverage, CoverageAt: at}}
	d.Coverage, err = u.dashboardCoverage(r, d.Stats)
	if err != nil {
		u.fail(w, r, 500, "Cannot read backup coverage.")
		return
	}
	u.renderBlock(w, "backup-coverage", u.newPage(r, "Backup coverage", d))
}

// runsView is the shared "runs-table" block contract: the dashboard shows a
// short unpaged list, the jobs page a paged one (RunsPager zero hides the
// pager). One contract, one block — the two pages can't drift apart.
type runsView struct {
	Runs         []domain.JobRun
	DeviceNames  map[int64]string
	RunsPager    pager
	RunsWidgetID string
	Failed24h    bool
}

func (u *ui) dashboard(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	stats, err := u.Store.DashboardStats(r.Context())
	if err != nil {
		u.fail(w, r, http.StatusInternalServerError, "storage error")
		return
	}
	runs, err := u.Store.ListRuns(r.Context(), 15)
	if err != nil {
		u.fail(w, r, http.StatusInternalServerError, "storage error")
		return
	}
	coverage, err := u.dashboardCoverage(r, stats)
	if err != nil {
		u.fail(w, r, 500, "Cannot read backup coverage.")
		return
	}
	security, err := u.Store.SecurityCounts(r.Context(), time.Now())
	if err != nil {
		u.fail(w, r, 500, "Cannot read security summary.")
		return
	}
	u.render(w, r, "dashboard", u.newPage(r, "Dashboard", dashboardData{
		Security: security,
		Stats:    stats,
		Coverage: coverage,
		runsView: runsView{Runs: runs, DeviceNames: u.deviceNames(r), RunsWidgetID: "w-runs"},
	}))
}

// runsFragment re-renders the recent-runs block; the dashboard and jobs
// pages refetch it on run.* SSE events. With ?page= it serves the jobs
// page's paged view (pager links target /ui/jobs), without it the
// dashboard's short list.
func (u *ui) runsFragment(w http.ResponseWriter, r *http.Request) {
	if r.URL.Query().Has("page") {
		limit, offset, pageN := pageWindow(r, runsPageSize)
		runs, total, err := u.filteredRunsPage(r, limit, offset)
		if err != nil {
			u.fail(w, r, http.StatusInternalServerError, "storage error")
			return
		}
		u.renderBlock(w, "runs-table", page{Admin: session(r).IsAdmin(), Data: runsView{
			Runs: runs, DeviceNames: u.deviceNames(r), RunsWidgetID: "w-jobs-runs",
			Failed24h: r.URL.Query().Get("filter") == "failed24h",
			RunsPager: newPagerAt("/ui/jobs", r.URL.Query(), pageN, runsPageSize, total),
		}})
		return
	}
	runs, err := u.Store.ListRuns(r.Context(), 15)
	if err != nil {
		u.fail(w, r, http.StatusInternalServerError, "storage error")
		return
	}
	u.renderBlock(w, "runs-table", page{Admin: session(r).IsAdmin(), Data: runsView{
		Runs: runs, DeviceNames: u.deviceNames(r), RunsWidgetID: "w-runs",
	}})
}

func (u *ui) filteredRunsPage(r *http.Request, limit, offset int) ([]domain.JobRun, int, error) {
	if r.URL.Query().Get("filter") == "failed24h" {
		return u.Store.ListFailedRunsPage(r.Context(), limit, offset, time.Now().Add(-24*time.Hour))
	}
	return u.Store.ListRunsPage(r.Context(), limit, offset)
}

// deviceNames maps device ids to names for tables that store only the id.
func (u *ui) deviceNames(r *http.Request) map[int64]string {
	names := map[int64]string{}
	devices, err := u.Store.ListDevices(r.Context())
	if err != nil {
		return names
	}
	for _, d := range devices {
		names[d.ID] = d.Name
	}
	return names
}
