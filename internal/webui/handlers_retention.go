package webui

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/BlackVS/gonetik/internal/retention"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
)

type retentionData struct {
	Legacy             RetentionInfo
	Selected           sqlite.RetentionSelection
	SavedDraftRevision int64
	Draft              sqlite.RetentionDraft
	Preview            bool
	PreviewAt          time.Time
	Decisions          []retention.Decision
	Keep, Delete       int
	PreviewError       string
	Issues             []sqlite.BackupReferenceIssue
}

func (u *ui) retentionPage(w http.ResponseWriter, r *http.Request) {
	if !u.needAdmin(w, r) {
		return
	}
	d, err := u.loadRetention(r.Context())
	if err != nil {
		u.fail(w, r, http.StatusInternalServerError, "Could not load retention settings.")
		return
	}
	u.render(w, r, "retention", u.newPage(r, "Backup retention", d))
}

func (u *ui) loadRetention(ctx context.Context) (retentionData, error) {
	d := retentionData{Legacy: u.Retention}
	var err error
	d.Draft, err = u.Store.GetRetentionDraft(ctx)
	if err != nil {
		return d, err
	}
	d.SavedDraftRevision = d.Draft.Revision
	if d.Draft.Revision == 0 {
		d.Draft.Policy.Timezone = "UTC"
	}
	d.Selected, err = u.Store.GetRetentionSelection(ctx)
	return d, err
}

func (u *ui) retentionSubmit(w http.ResponseWriter, r *http.Request) {
	if !u.needAdmin(w, r) {
		return
	}
	var p retention.Policy
	for _, field := range []struct {
		name string
		dest *int
	}{
		{"keep_last", &p.KeepLast}, {"weekly", &p.Weekly}, {"monthly", &p.Monthly}, {"yearly", &p.Yearly},
	} {
		n, err := strconv.Atoi(r.FormValue(field.name))
		if err != nil || n < 0 {
			u.fail(w, r, http.StatusBadRequest, "Retention counts must be non-negative whole numbers.")
			return
		}
		*field.dest = n
	}
	p.Timezone = strings.TrimSpace(r.FormValue("timezone"))
	if _, err := retention.Preview(p, nil); err != nil {
		u.fail(w, r, http.StatusBadRequest, "Choose an explicit timezone such as UTC or Europe/Kyiv. Local and unknown timezones are not supported.")
		return
	}
	revision, err := strconv.ParseInt(r.FormValue("revision"), 10, 64)
	if err != nil || revision < 0 {
		u.fail(w, r, http.StatusBadRequest, "Invalid draft revision. Reload the page.")
		return
	}
	switch r.FormValue("action") {
	case "save":
		_, err := u.Store.SaveRetentionDraft(r.Context(), p, revision, session(r).Actor)
		if errors.Is(err, sqlite.ErrRetentionDraftConflict) {
			u.fail(w, r, http.StatusConflict, "The retention draft changed in another session. Reload this page before saving; your changes were not saved.")
			return
		}
		if err != nil {
			u.fail(w, r, http.StatusInternalServerError, "Could not save the retention draft.")
			return
		}
		u.flashRedirect(w, r, "/ui/admin/retention", "Retention draft saved. Active cleanup policy was not changed.")
	case "preview":
		d, loadErr := u.loadRetention(r.Context())
		if loadErr != nil {
			u.fail(w, r, http.StatusInternalServerError, "Could not load retention settings.")
			return
		}
		d.Draft = sqlite.RetentionDraft{Revision: revision, Policy: p}
		d.Preview, d.PreviewAt = true, time.Now()
		d.Decisions, err = u.Store.PreviewRetention(r.Context(), p)
		if err != nil {
			d.PreviewError = "Preview unavailable: backup metadata or recovery references could not be validated. No decisions were produced."
			issues, diagErr := u.Store.ListBackupReferenceIssues(r.Context())
			if diagErr == nil {
				d.Issues = issues
			}
		} else {
			for i := range d.Decisions {
				decision := &d.Decisions[i]
				if decision.Keep {
					d.Keep++
				} else {
					d.Delete++
				}
				for j, reason := range decision.Reasons {
					decision.Reasons[j] = retentionReason(reason)
				}
			}
		}
		u.render(w, r, "retention", u.newPage(r, "Backup retention", d))
	default:
		u.fail(w, r, http.StatusBadRequest, "Choose Preview or Save draft.")
	}
}

func (u *ui) retentionActivate(w http.ResponseWriter, r *http.Request) { u.retentionSelect(w, r, true) }
func (u *ui) retentionLegacy(w http.ResponseWriter, r *http.Request)   { u.retentionSelect(w, r, false) }

func (u *ui) retentionSelect(w http.ResponseWriter, r *http.Request, calendar bool) {
	if !u.needAdmin(w, r) {
		return
	}
	d, err := u.loadRetention(r.Context())
	if err != nil {
		u.fail(w, r, http.StatusInternalServerError, "Could not load retention settings.")
		return
	}
	kind, phrase := "retention-legacy", "legacy retention"
	summary := fmt.Sprintf("Return to legacy retention: changed text %d days, unchanged text %d days, binary %d days with keep-last %d?", u.Retention.ChangedDays, u.Retention.UnchangedDays, u.Retention.BinaryDays, u.Retention.BinaryKeepLast)
	warning := "The next scheduled cleanup will use these legacy settings. Backups removed by cleanup cannot be recovered by changing this policy again. Audit retention is separate."
	if calendar {
		if d.Draft.Revision == 0 {
			u.fail(w, r, http.StatusBadRequest, "Save a calendar draft before activating it.")
			return
		}
		decisions, err := u.Store.PreviewRetention(r.Context(), d.Draft.Policy)
		if err != nil {
			u.fail(w, r, http.StatusConflict, "Cannot activate: backup metadata or recovery references need attention. Preview the saved draft and repair the reported references.")
			return
		}
		keep, remove := 0, 0
		for _, decision := range decisions {
			if decision.Keep {
				keep++
			} else {
				remove++
			}
		}
		p := d.Draft.Policy
		kind, phrase = "retention-calendar", "calendar retention"
		summary = fmt.Sprintf("Activate saved draft revision %d: last %d, weekly %d, monthly %d, yearly %d, timezone %s? Current preview: %d keep, %d would delete.", d.Draft.Revision, p.KeepLast, p.Weekly, p.Monthly, p.Yearly, p.Timezone, keep, remove)
		warning = "The next scheduled cleanup will use this saved policy for text and binary backups. Unsaved form edits are excluded. Preview is advisory; cleanup checks current backups and protections again. Deleted backups cannot be recovered by changing policy. Upgrade every instance sharing this database before activating calendar retention."
	}
	// Bind the displayed preview/selection to the intent as server-owned values.
	// Submitted revision fields are validated after confirmation, including stale
	// pages; they cannot name a future revision whose policy was never displayed.
	if r.FormValue("intent") == "" {
		_ = r.ParseForm()
		r.PostForm.Set("observed_selection_revision", strconv.FormatInt(d.Selected.Revision, 10))
		r.PostForm.Set("previewed_draft_revision", strconv.FormatInt(d.Draft.Revision, 10))
	}
	values, ok := u.confirmedTyping(w, r, kind, summary, warning, phrase)
	if !ok {
		return
	}
	// Read staged values only after the shared intent has checked kind and path.
	selected, err := strconv.ParseInt(values.Get("selection_revision"), 10, 64)
	if err != nil || selected < 0 {
		u.fail(w, r, http.StatusBadRequest, "Invalid selection revision. Reload the page.")
		return
	}
	if values.Get("selection_revision") != values.Get("observed_selection_revision") {
		u.fail(w, r, http.StatusConflict, "Retention settings changed before confirmation. Reload and review before trying again.")
		return
	}
	if calendar {
		draft, parseErr := strconv.ParseInt(values.Get("draft_revision"), 10, 64)
		if parseErr != nil || draft <= 0 {
			u.fail(w, r, http.StatusBadRequest, "Invalid saved draft revision. Reload the page.")
			return
		}
		if values.Get("draft_revision") != values.Get("previewed_draft_revision") {
			u.fail(w, r, http.StatusConflict, "The saved draft changed before confirmation. Reload and review before trying again.")
			return
		}
		_, err = u.Store.SelectRetentionDraft(r.Context(), draft, selected, session(r).Actor)
	} else {
		_, err = u.Store.SelectLegacyRetention(r.Context(), selected, session(r).Actor)
	}
	if errors.Is(err, sqlite.ErrRetentionDraftConflict) || errors.Is(err, sqlite.ErrRetentionSelectionConflict) {
		u.fail(w, r, http.StatusConflict, "Retention settings changed during confirmation. Reload and review before trying again; the active policy was not changed.")
		return
	}
	if err != nil {
		u.fail(w, r, http.StatusInternalServerError, "Could not select the retention policy.")
		return
	}
	message := "Legacy retention selected for scheduled cleanup."
	if calendar {
		message = "Saved calendar retention selected for scheduled cleanup."
	}
	u.flashRedirect(w, r, "/ui/admin/retention", message)
}

func retentionReason(reason string) string {
	switch reason {
	case "policy_disabled":
		return "All rules disabled (keep everything)"
	case "keep_last":
		return "Keep last"
	case "keep_weekly":
		return "Weekly selection"
	case "keep_monthly":
		return "Monthly selection"
	case "keep_yearly":
		return "Yearly selection"
	case "covered_weekly":
		return "Week already covered"
	case "covered_monthly":
		return "Month already covered"
	case "covered_yearly":
		return "Year already covered"
	case "outside_policy":
		return "Outside selected retention periods"
	case "newest_text_baseline":
		return "Protected: latest text baseline"
	case "newest_binary":
		return "Protected: newest binary backup"
	case "rollback_reference":
		return "Protected: change-plan rollback reference"
	case "manual_protection":
		return "Protected by operator (excluded from retention counts)"
	default:
		return reason
	}
}
