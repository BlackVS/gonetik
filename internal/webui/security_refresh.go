package webui

import (
	"encoding/json"
	"fmt"
	"github.com/BlackVS/gonetik/internal/securityfeed"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
	"net/http"
	"net/url"
	"time"
)

type securitySourceRow struct {
	sqlite.SecurityFeedState
	NextRoutine string
	NextManual  string
}

func securitySourceView(row sqlite.SecurityFeedState) securitySourceRow {
	v := securitySourceRow{SecurityFeedState: row}
	attempted, err := time.Parse(time.RFC3339Nano, row.AttemptedAt)
	if err == nil {
		v.NextRoutine = attempted.Add(6 * time.Hour).UTC().Format(time.RFC3339)
		v.NextManual = attempted.Add(time.Minute).UTC().Format(time.RFC3339)
	}
	if row.AttemptedParser < securityfeed.ParserVersion(row.Source) {
		v.NextRoutine = "Next check (parser upgrade)"
	}
	if row.AttemptedAt == "" {
		v.NextManual = "Now"
	}
	if row.Source == "cisa-kev" && len(row.Snapshot) > 0 && row.ParsedParser < securityfeed.ParserVersion(row.Source) {
		v.LastError = securityfeed.ApplicabilityRefreshNotice + " " + row.LastError
	}
	if row.Source != "cisa-kev" && len(row.Snapshot) > 0 {
		var snapshot securityfeed.Snapshot
		if json.Unmarshal(row.Snapshot, &snapshot) == nil && snapshot.NeedsApplicabilityRefresh() {
			v.LastError = securityfeed.ApplicabilityRefreshNotice
			if row.LastError != "" {
				v.LastError += " " + row.LastError
			}
		}
	}
	return v
}

func (u *ui) securityRefresh(w http.ResponseWriter, r *http.Request) {
	if !u.needAdmin(w, r) || !u.needEngine(w, r) {
		return
	}
	if _, ok := u.confirmed(w, r, "security-refresh", "Refresh public Security sources now?", "Downloads and parses public advisory sources in the background. No router is contacted. Previous evidence is retained if a source fails. Duplicate requests are coalesced; each source allows at most one explicit attempt per minute. Run a Security check afterwards to update saved fleet counts."); !ok {
		return
	}
	id, added, err := u.Engine.EnqueueSecurityRefresh(r.Context())
	if err != nil {
		u.fail(w, r, 500, "Could not queue the source refresh. Inspect run history before retrying.")
		return
	}
	u.audit(r, "security.refresh", 0, fmt.Sprintf("run=%d queued=%t", id, added))
	target := "/ui/security"
	filter := r.FormValue("filter")
	switch filter {
	case "affected", "assessment", "recheck", "conflicts", "unsupported", "unavailable":
		target += "?filter=" + url.QueryEscape(filter)
	}
	u.flashRedirect(w, r, target+"#public-sources", fmt.Sprintf("Source refresh run #%d is queued or was already requested recently. Open its Details below for progress. This does not yet confirm a successful refresh.", id))
}
