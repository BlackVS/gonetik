package webui

import (
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
	"github.com/robfig/cron/v3"
)

type jobTargetChoice struct {
	Value, Label string
	Selected     bool
}
type jobEditData struct {
	Def                   domain.JobDefinition
	Version               string
	Devices, Groups, Tags []jobTargetChoice
	Channels              []string
	Sections              []jobTargetChoice
}

func (u *ui) jobEdit(w http.ResponseWriter, r *http.Request) {
	if !u.needAdmin(w, r) {
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	id, err := pathID(r)
	if err != nil || id <= 0 {
		u.fail(w, r, 400, "invalid job id")
		return
	}
	def, err := u.Store.JobDefByID(r.Context(), id)
	if errors.Is(err, sql.ErrNoRows) {
		u.fail(w, r, 404, "job not found")
		return
	}
	if err != nil {
		u.fail(w, r, 500, "storage error")
		return
	}
	if !u.needJobCapability(w, r, def.Kind) {
		return
	}
	switch def.Kind {
	case domain.JobConfigBackup, domain.JobBinaryBackup, domain.JobUpdateCheck, domain.JobFacts, domain.JobConfigAudit, domain.JobSecurityCheck, domain.JobReport:
	default:
		u.fail(w, r, 400, "this job kind cannot be edited in the GUI")
		return
	}
	if r.Method == http.MethodPost {
		if def.Kind == domain.JobReport {
			if _, ok := u.confirmed(w, r, "report-edit", fmt.Sprintf("Save report task %q?", def.Name), "Future reports use the entered recipients, sections, scope and UTC schedule. The enabled state is preserved. No email is sent by saving."); !ok {
				return
			}
		}
		def.Name = strings.TrimSpace(r.FormValue("name"))
		def.CronExpr = strings.TrimSpace(r.FormValue("cron"))
		if def.Kind == domain.JobReport {
			def.CronExpr, err = reportCron(def.CronExpr)
			if err != nil {
				u.fail(w, r, 400, err.Error())
				return
			}
		}
		if def.Name == "" || def.CronExpr == "" {
			u.fail(w, r, 400, "name and cron are required")
			return
		}
		if _, err = cron.ParseStandard(def.CronExpr); err != nil {
			u.fail(w, r, 400, "invalid cron: "+err.Error())
			return
		}
		if err = r.ParseForm(); err != nil {
			u.fail(w, r, 400, "invalid form")
			return
		}
		def.Targets = domain.TargetSelector{Tags: r.PostForm["target_tags"], Groups: r.PostForm["target_groups"]}
		if tag := r.FormValue("new_tag"); tag != "" && !slices.Contains(def.Targets.Tags, tag) {
			def.Targets.Tags = append(def.Targets.Tags, tag)
		}
		for _, value := range r.PostForm["target_devices"] {
			n, err := strconv.ParseInt(value, 10, 64)
			if err != nil || n <= 0 {
				u.fail(w, r, 400, "invalid device target")
				return
			}
			def.Targets.Devices = append(def.Targets.Devices, n)
		}
		if def.Params == nil {
			def.Params = map[string]string{}
		}
		if def.Kind == domain.JobReport {
			def.Params["sections"] = strings.Join(r.PostForm["sections"], ",")
			def.Params["recipients"] = r.FormValue("recipients")
			if _, err := sqlite.ReportOptions(def.Params); err != nil {
				u.fail(w, r, 400, err.Error())
				return
			}
		}
		if def.Kind == domain.JobConfigBackup {
			v := r.FormValue("sensitive")
			if v != "true" && v != "false" {
				u.fail(w, r, 400, "select an export mode")
				return
			}
			def.Params["sensitive"] = v
		}
		if def.Kind == domain.JobUpdateCheck {
			v := r.FormValue("channel")
			if v != "" && !slices.Contains(domain.PickableChains(), v) && v != def.Params["channel"] {
				u.fail(w, r, 400, "invalid update channel")
				return
			}
			def.Params["channel"] = v
		}
		err = u.Store.EditJobDef(r.Context(), def, r.FormValue("version"))
		if errors.Is(err, sql.ErrNoRows) {
			u.fail(w, r, 404, "job not found")
			return
		}
		if errors.Is(err, sqlite.ErrJobEditConflict) || errors.Is(err, sqlite.ErrJobEditBusy) || errors.Is(err, sqlite.ErrJobExportModeFixed) || errors.Is(err, sqlite.ErrJobTargetMissing) {
			u.fail(w, r, 409, err.Error())
			return
		}
		if err != nil {
			u.fail(w, r, 400, "could not save job; check that its name is unique and retry")
			return
		}
		u.audit(r, "job.edit", 0, fmt.Sprintf("definition=%d", id))
		u.flashRedirect(w, r, "/ui/jobs", "Job saved. Scheduling refreshes within a minute; no run was started.")
		return
	}
	data := jobEditData{Def: def, Version: sqlite.JobDefinitionVersion(def), Channels: domain.PickableChains()}
	for _, section := range []jobTargetChoice{{Value: "security", Label: "Security"}, {Value: "backups", Label: "Backup health"}, {Value: "storage", Label: "Storage health (installation-wide)"}} {
		section.Selected = slices.Contains(strings.Split(def.Params["sections"], ","), section.Value)
		data.Sections = append(data.Sections, section)
	}
	if c := def.Params["channel"]; c != "" && !slices.Contains(data.Channels, c) {
		data.Channels = append(data.Channels, c)
	}
	devices, err := u.Store.ListDevices(r.Context())
	if err != nil {
		u.fail(w, r, 500, "storage error")
		return
	}
	seen := map[int64]bool{}
	tags := append([]string(nil), def.Targets.Tags...)
	for _, d := range devices {
		data.Devices = append(data.Devices, jobTargetChoice{strconv.FormatInt(d.ID, 10), d.Name, slices.Contains(def.Targets.Devices, d.ID)})
		seen[d.ID] = true
		for _, tag := range d.Tags {
			if !slices.Contains(tags, tag) {
				tags = append(tags, tag)
			}
		}
	}
	for _, tag := range tags {
		data.Tags = append(data.Tags, jobTargetChoice{tag, tag, slices.Contains(def.Targets.Tags, tag)})
	}
	for _, n := range def.Targets.Devices {
		if !seen[n] {
			data.Devices = append(data.Devices, jobTargetChoice{strconv.FormatInt(n, 10), fmt.Sprintf("Unavailable device #%d", n), true})
		}
	}
	groups, err := u.Store.ListGroups(r.Context())
	if err != nil {
		u.fail(w, r, 500, "storage error")
		return
	}
	names := map[string]bool{}
	for _, g := range groups {
		data.Groups = append(data.Groups, jobTargetChoice{g.Name, g.Name, slices.Contains(def.Targets.Groups, g.Name)})
		names[g.Name] = true
	}
	for _, n := range def.Targets.Groups {
		if !names[n] {
			data.Groups = append(data.Groups, jobTargetChoice{n, n + " (unavailable)", true})
		}
	}
	u.render(w, r, "job-edit", u.newPage(r, "Edit scheduled job", data))
}
