package webui

import (
	"fmt"
	"github.com/BlackVS/gonetik/internal/jobs"
	"net/http"

	"github.com/BlackVS/gonetik/internal/configaudit"
	"github.com/BlackVS/gonetik/internal/domain"
)

// auditFindingView is one config-audit finding, with its severity already
// mapped to a pill class so the template composes tokens rather than deciding
// colors itself.
type auditFindingView struct {
	Severity string
	SevPill  string
	Category string
	Section  string
	Message  string
	Fix      string
}

type ackFindingView struct {
	Severity   string
	Category   string
	Section    string
	Message    string
	Reason     string
	DeclaredBy string
}

type auditTabData struct {
	Device      domain.Device
	HasSnapshot bool
	SnapshotID  int64
	OSVersion   string
	OK          bool
	// LegacyDeclined: the legacy rules did not run because the snapshot records
	// no RouterOS version. Surfaced so a clean-looking pane cannot be mistaken
	// for a legacy audit that actually ran — the same honesty the CLI shows.
	Incomplete     []string
	LegacyDeclined bool
	Findings       []auditFindingView
	// Acknowledged are findings the operator accepted via `gonetik fact ack`.
	// Shown, dimmed, with the reason — an accepted risk stays visible.
	Acknowledged []ackFindingView
	// Err is a real failure (engine down, storage). NoSnapshot is the ordinary
	// empty state — the device has never been backed up — and reads as guidance,
	// not an error.
	Err        string
	NoSnapshot bool
}

// sevPill maps a finding severity onto the existing state-pill palette:
// high is the irreversible-danger red, medium the busy amber, low the muted
// idle. No new CSS — the audit reuses the same vocabulary as every other pill.
func sevPill(s configaudit.Severity) string {
	switch s {
	case configaudit.SevHigh:
		return "pill pill-bad"
	case configaudit.SevMedium:
		return "pill pill-busy"
	default:
		return "pill pill-idle"
	}
}

// Legacy links now lead to the saved Config checks detail.
func (u *ui) deviceAuditFragment(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r)
	if err != nil {
		u.fail(w, r, 400, "Invalid device.")
		return
	}
	http.Redirect(w, r, fmt.Sprintf("/ui/security/config-checks/%d", id), http.StatusSeeOther)
}

func auditReportView(dev domain.Device, rep jobs.ConfigAuditReport) auditTabData {
	data := auditTabData{Device: dev, HasSnapshot: rep.SnapshotID > 0, SnapshotID: rep.SnapshotID, OSVersion: rep.OSVersion, OK: rep.OK, LegacyDeclined: rep.LegacyDeclined, Incomplete: rep.Incomplete}
	for _, f := range rep.Findings {
		data.Findings = append(data.Findings, auditFindingView{Severity: string(f.Severity), SevPill: sevPill(f.Severity), Category: string(f.Category), Section: f.Section, Message: f.Message, Fix: f.Fix})
	}
	for _, a := range rep.Acknowledged {
		data.Acknowledged = append(data.Acknowledged, ackFindingView{Severity: string(a.Finding.Severity), Category: string(a.Finding.Category), Section: a.Finding.Section, Message: a.Finding.Message, Reason: a.Reason, DeclaredBy: a.DeclaredBy})
	}
	return data
}
