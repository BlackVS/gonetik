package webui

import (
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"time"

	"github.com/robfig/cron/v3"

	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
)

const runsPageSize = 30

type jobsData struct {
	Groups         []sqlite.DeviceGroup
	Defs           []domain.JobDefinition
	ForwardHistory map[int64]sqlite.ForwardHistory
	Kinds          []string
	runsView
}

var jobKinds = []string{"config_backup", "binary_backup", "update_check", "facts", "security_check", "config_audit"}

func (u *ui) jobsPage(w http.ResponseWriter, r *http.Request) {
	if target := r.URL.Query().Get("run"); target != "" {
		id, err := strconv.ParseInt(target, 10, 64)
		if err != nil || id <= 0 {
			u.fail(w, r, http.StatusBadRequest, "invalid run id")
			return
		}
		page, err := u.Store.RunPage(r.Context(), id, runsPageSize)
		if errors.Is(err, sql.ErrNoRows) {
			u.fail(w, r, http.StatusNotFound, "run not found")
			return
		}
		if err != nil {
			u.fail(w, r, http.StatusInternalServerError, "storage error")
			return
		}
		http.Redirect(w, r, fmt.Sprintf("/ui/jobs?page=%d#run-%d", page, id), http.StatusSeeOther)
		return
	}
	defs, err := u.Store.ListJobDefs(r.Context())
	if err != nil {
		u.fail(w, r, http.StatusInternalServerError, "storage error")
		return
	}
	filtered := defs[:0]
	for _, def := range defs {
		if def.Kind != domain.JobExternalCopy {
			filtered = append(filtered, def)
		}
	}
	defs = filtered
	limit, offset, pageN := pageWindow(r, runsPageSize)
	runs, total, err := u.filteredRunsPage(r, limit, offset)
	if err != nil {
		u.fail(w, r, http.StatusInternalServerError, "storage error")
		return
	}
	groups, err := u.Store.ListGroups(r.Context())
	if err != nil {
		u.fail(w, r, http.StatusInternalServerError, "storage error")
		return
	}
	var history map[int64]sqlite.ForwardHistory
	for _, def := range defs {
		if def.Kind == domain.JobDNSForwarders && jobAvailable(def.Kind) {
			history, err = u.Store.ForwardHistory(r.Context())
			if err != nil {
				u.fail(w, r, 500, "Could not read DNS job history.")
				return
			}
			break
		}
	}
	u.render(w, r, "jobs", u.newPage(r, "Jobs", jobsData{ForwardHistory: history,
		Defs: defs, Kinds: jobKinds, Groups: groups,
		runsView: runsView{
			Runs: runs, DeviceNames: u.deviceNames(r), RunsWidgetID: "w-jobs-runs",
			Failed24h: r.URL.Query().Get("filter") == "failed24h",
			RunsPager: newPagerAt("/ui/jobs", r.URL.Query(), pageN, runsPageSize, total),
		},
	}))
}

type jobRunData struct {
	Run        domain.JobRun
	DeviceName string
}

func (u *ui) jobRunPage(w http.ResponseWriter, r *http.Request) {
	if !u.needAdmin(w, r) {
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	id, err := pathID(r)
	if err != nil || id <= 0 {
		u.fail(w, r, http.StatusBadRequest, "invalid run id")
		return
	}
	run, err := u.Store.RunByID(r.Context(), id)
	if errors.Is(err, sql.ErrNoRows) {
		u.fail(w, r, http.StatusNotFound, "run not found")
		return
	}
	if err != nil {
		u.fail(w, r, http.StatusInternalServerError, "storage error")
		return
	}
	if run.Kind == domain.JobExternalCopy {
		http.Redirect(w, r, fmt.Sprintf("/ui/external-copies/runs/%d", id), http.StatusSeeOther)
		return
	}
	name := ""
	if run.Kind == domain.JobReport {
		name = "Fleet report"
	}
	if run.DeviceID != 0 {
		dev, err := u.Store.GetDevice(r.Context(), run.DeviceID)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			u.fail(w, r, http.StatusInternalServerError, "storage error")
			return
		}
		name = dev.Name
	}
	u.render(w, r, "run", u.newPage(r, fmt.Sprintf("Run #%d", id), jobRunData{Run: run, DeviceName: name}))
}

func (u *ui) jobCreate(w http.ResponseWriter, r *http.Request) {
	if !u.needAdmin(w, r) {
		return
	}
	name := r.FormValue("name")
	kind := r.FormValue("kind")
	cronExpr := r.FormValue("cron")
	params := map[string]string{}
	if domain.JobKind(kind) == domain.JobConfigBackup {
		mode := r.FormValue("sensitive")
		switch mode {
		case "", "false":
			params["sensitive"] = "false"
		case "true":
			params["sensitive"] = "true"
		default:
			u.fail(w, r, http.StatusBadRequest, "select an export mode")
			return
		}
	}
	if name == "" || cronExpr == "" {
		u.fail(w, r, http.StatusBadRequest, "name and cron are required")
		return
	}
	switch domain.JobKind(kind) {
	case domain.JobConfigBackup, domain.JobBinaryBackup, domain.JobUpdateCheck, domain.JobFacts, domain.JobSecurityCheck, domain.JobConfigAudit:
	default:
		u.fail(w, r, http.StatusBadRequest, "unknown job kind")
		return
	}
	if _, err := cron.ParseStandard(cronExpr); err != nil {
		u.fail(w, r, http.StatusBadRequest, "invalid cron: "+err.Error())
		return
	}
	groups, err := u.targetGroupSelection(r)
	if err != nil {
		u.fail(w, r, http.StatusBadRequest, err.Error())
		return
	}
	sel := domain.TargetSelector{Tags: splitCSV(r.FormValue("tags")), Groups: groups}
	for _, dn := range splitCSV(r.FormValue("devices")) {
		dev, err := u.Store.DeviceByName(r.Context(), dn)
		if err != nil {
			u.fail(w, r, http.StatusBadRequest, "device "+dn+" not found")
			return
		}
		sel.Devices = append(sel.Devices, dev.ID)
	}
	if _, err := u.Store.CreateJobDef(r.Context(), domain.JobDefinition{
		Name: name, Kind: domain.JobKind(kind), CronExpr: cronExpr,
		Targets: sel, Params: params, Enabled: true,
	}); err != nil {
		u.fail(w, r, http.StatusBadRequest, err.Error())
		return
	}
	u.audit(r, "job.add", 0, name)
	u.flashRedirect(w, r, "/ui/jobs", "Job scheduled.")
}

// jobRun keeps the definition identity so workers use its saved options and
// successful backups count toward that definition's coverage.
func (u *ui) jobRun(w http.ResponseWriter, r *http.Request) {
	if !u.needAdmin(w, r) || !u.needEngine(w, r) {
		return
	}
	id, err := pathID(r)
	if err != nil {
		u.fail(w, r, http.StatusBadRequest, "invalid job id")
		return
	}
	def, err := u.Store.JobDefByID(r.Context(), id)
	if errors.Is(err, sql.ErrNoRows) {
		u.fail(w, r, http.StatusNotFound, "job not found")
		return
	}
	if err != nil {
		u.fail(w, r, http.StatusInternalServerError, "storage error")
		return
	}
	if !u.needJobCapability(w, r, def.Kind) {
		return
	}
	if def.Kind == domain.JobReport {
		if !u.reportConfirm(w, r, def, "run") {
			return
		}
		runID, added, err := u.Engine.EnqueueReport(r.Context(), def, false)
		if err != nil {
			u.fail(w, r, 400, err.Error())
			return
		}
		u.audit(r, "report.run", 0, fmt.Sprintf("definition=%d run=%d queued=%t", id, runID, added))
		u.flashRedirect(w, r, "/ui/jobs", fmt.Sprintf("Report run #%d queued or already pending. Open its Details in run history for the delivery result; this does not yet confirm email acceptance.", runID))
		return
	}
	switch def.Kind {
	case domain.JobDNSForwarders:
		if !def.Enabled || def.Params["approval"] == "" {
			u.fail(w, r, 409, "Review the disabled DNS schedule before running.")
			return
		}
	case domain.JobConfigBackup, domain.JobBinaryBackup, domain.JobUpdateCheck, domain.JobFacts, domain.JobConfigAudit, domain.JobSecurityCheck:
	default:
		u.fail(w, r, http.StatusBadRequest, "this job kind cannot be run from the GUI")
		return
	}
	ids, err := u.Store.ResolveTargets(r.Context(), def.Targets)
	if err != nil {
		u.fail(w, r, http.StatusBadRequest, "could not resolve saved job targets")
		return
	}
	if len(ids) == 0 {
		u.flashRedirect(w, r, "/ui/jobs", "No devices match this job's saved targets. No runs queued.")
		return
	}
	queued, existing := 0, 0
	for _, deviceID := range ids {
		runID, added, err := u.Engine.Enqueue(r.Context(), def.Kind, deviceID, def.ID)
		if err != nil {
			u.audit(r, "job.run", 0, fmt.Sprintf("definition=%d queued=%d existing=%d incomplete=true", id, queued, existing))
			u.fail(w, r, http.StatusInternalServerError, fmt.Sprintf("Could not queue all targets: %d new runs queued, %d already queued. Check run history before retrying.", queued, existing))
			return
		}
		if added {
			queued++
		} else if runID > 0 {
			existing++
		}
	}
	u.audit(r, "job.run", 0, fmt.Sprintf("definition=%d queued=%d existing=%d", id, queued, existing))
	u.flashRedirect(w, r, "/ui/jobs", fmt.Sprintf("Job %q: %d new runs queued, %d already queued. See run history below. Schedule unchanged.", def.Name, queued, existing))
}

func (u *ui) jobToggle(w http.ResponseWriter, r *http.Request) {
	if !u.needAdmin(w, r) {
		return
	}
	id, err := pathID(r)
	if err != nil {
		u.fail(w, r, http.StatusBadRequest, "invalid id")
		return
	}
	def, err := u.Store.JobDefByID(r.Context(), id)
	if err != nil || def.Kind == domain.JobExternalCopy {
		u.fail(w, r, 400, "Use External copies to manage this schedule.")
		return
	}
	enabled := r.FormValue("enabled") == "true"
	if !u.needJobCapability(w, r, def.Kind) {
		return
	}
	if def.Kind == domain.JobReport {
		if !u.reportConfirm(w, r, def, "toggle") {
			return
		}
		enabled = r.FormValue("enabled") == "true"
	}
	if def.Kind == domain.JobReport {
		err = u.Store.SetReportEnabled(r.Context(), id, r.FormValue("report_version"), enabled)
	} else {
		err = u.Store.SetJobDefEnabled(r.Context(), id, enabled)
		if def.Kind == domain.JobDNSForwarders && errors.Is(err, sqlite.ErrJobEditConflict) {
			u.fail(w, r, http.StatusConflict, "DNS schedule changed. Refresh Jobs. If approval expired, delete the old schedule and create a new one on the router DNS tab.")
			return
		}
	}
	if err != nil {
		u.fail(w, r, http.StatusInternalServerError, "storage error")
		return
	}
	u.audit(r, "job.toggle", 0, strconv.FormatBool(enabled))
	msg := "Job disabled."
	if enabled {
		msg = "Job enabled."
	}
	u.flashRedirect(w, r, "/ui/jobs", msg)
}

func (u *ui) jobDelete(w http.ResponseWriter, r *http.Request) {
	if !u.needAdmin(w, r) {
		return
	}
	id, err := pathID(r)
	if err != nil {
		u.fail(w, r, http.StatusBadRequest, "invalid id")
		return
	}
	def, err := u.Store.JobDefByID(r.Context(), id)
	if err != nil {
		u.fail(w, r, http.StatusNotFound, "job not found")
		return
	}
	if !u.needJobCapability(w, r, def.Kind) {
		return
	}
	if _, ok := u.confirmed(w, r, "job-delete",
		fmt.Sprintf("Delete scheduled job %q?", def.Name),
		"The schedule is removed permanently (run history is kept)."); !ok {
		return
	}
	if err := u.Store.DeleteJobDef(r.Context(), id); err != nil {
		u.fail(w, r, http.StatusInternalServerError, "storage error")
		return
	}
	u.audit(r, "job.delete", 0, def.Name)
	u.flashRedirect(w, r, "/ui/jobs", fmt.Sprintf("Job %q deleted.", def.Name))
}

const auditPageSize = 100

type auditData struct {
	Entries []domain.AuditEntry
	Filter  sqlite.AuditFilter
	Since   string
	Pager   pager
}

func (u *ui) auditPage(w http.ResponseWriter, r *http.Request) {
	// Admin-only for the same reason GET /api/v1/audit is admin-scoped: the
	// audit log reveals administrative activity (who rotated which credential,
	// what was restored where). The two surfaces must agree on who may read it.
	if !u.needAdmin(w, r) {
		return
	}
	q := r.URL.Query()
	f := sqlite.AuditFilter{Actor: q.Get("actor"), Action: q.Get("action")}
	sinceStr := q.Get("since")
	if sinceStr != "" {
		if d, err := time.ParseDuration(sinceStr); err == nil {
			f.Since = time.Now().Add(-d)
		}
	}
	limit, offset, pageN := pageWindow(r, auditPageSize)
	entries, total, err := u.Store.ListAuditPage(r.Context(), f, limit, offset)
	if err != nil {
		u.fail(w, r, http.StatusInternalServerError, "storage error")
		return
	}
	u.render(w, r, "audit", u.newPage(r, "Audit log", auditData{
		Entries: entries, Filter: f, Since: sinceStr,
		Pager: newPager(r, pageN, auditPageSize, total),
	}))
}

// targetGroupSelection validates literal group names without CSV splitting.
func (u *ui) targetGroupSelection(r *http.Request) ([]string, error) {
	if err := r.ParseForm(); err != nil {
		return nil, err
	}
	groups := r.PostForm["target_groups"]
	for _, name := range groups {
		id, err := u.Store.GroupByName(r.Context(), name)
		if err != nil {
			return nil, err
		}
		if id == 0 {
			return nil, fmt.Errorf("selected group no longer exists; reload and select again")
		}
	}
	return groups, nil
}
