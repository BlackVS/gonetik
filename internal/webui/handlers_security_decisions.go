package webui

import (
	"fmt"
	"net/http"
	"strconv"

	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
	"github.com/go-chi/chi/v5"
)

func (u *ui) securityDecision(w http.ResponseWriter, r *http.Request) {
	if !u.needAdmin(w, r) {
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
	values, ok := u.confirmed(w, r, "security-decision", fmt.Sprintf("Record %q as %q for all routers running RouterOS %s?", r.FormValue("cve"), r.FormValue("verdict"), dev.OSVersion), "This shared decision applies to all current and future routers with this exact RouterOS version and replaces earlier decisions for this CVE and version. Changing a router's version changes which decision applies. Changed applicability evidence expires the decision. Automatic findings and alerts are unchanged. Your name, time, reviewed evidence and any comment remain in history.")
	if !ok {
		return
	}
	if err = u.Store.SaveSecurityDecision(r.Context(), id, values.Get("cve"), values.Get("token"), values.Get("verdict"), values.Get("rationale"), session(r).Actor); err != nil {
		u.fail(w, r, 409, "Decision was not saved. Reload the finding and check its current version and evidence; comments must not exceed 2048 bytes.")
		return
	}
	target := fmt.Sprintf("/ui/security/devices/%d", id)
	if p, err := strconv.Atoi(values.Get("page")); err == nil && p > 1 {
		target += fmt.Sprintf("?page=%d", p)
	}
	u.flashRedirect(w, r, target, "Operator decision recorded. Automatic source evidence remains visible.")
}

func (u *ui) securityDecisionRevoke(w http.ResponseWriter, r *http.Request) {
	if !u.needAdmin(w, r) {
		return
	}
	id, err := pathID(r)
	if err != nil {
		u.fail(w, r, 400, "Invalid device.")
		return
	}
	_, err = u.Store.GetDevice(r.Context(), id)
	if err != nil {
		u.fail(w, r, 404, "Device not found.")
		return
	}
	summary, warning := "", ""
	if r.FormValue("intent") == "" {
		decisionID, err := strconv.ParseInt(r.FormValue("decision"), 10, 64)
		if err != nil || decisionID <= 0 {
			u.fail(w, r, 400, "Invalid decision.")
			return
		}
		decision, err := u.Store.SecurityDecision(r.Context(), id, decisionID)
		if err != nil {
			u.fail(w, r, 404, "Decision not found.")
			return
		}
		scope := "this router only (legacy decision)"
		if decision.DeviceID == 0 {
			scope = "all current and future routers with this version"
		}
		summary = fmt.Sprintf("Revoke decision #%d for %s on RouterOS %s?", decision.ID, decision.CVE, decision.Version)
		warning = "This removes the operator assessment for " + scope + ". History and any comment remain available; automatic evidence and alerts are unchanged."
	}
	values, ok := u.confirmed(w, r, "security-decision-revoke", summary, warning)
	if !ok {
		return
	}
	decisionID, err := strconv.ParseInt(values.Get("decision"), 10, 64)
	if err != nil || decisionID <= 0 {
		u.fail(w, r, 400, "Invalid decision.")
		return
	}
	if err = u.Store.RevokeSecurityDecision(r.Context(), id, decisionID, session(r).Actor); err != nil {
		u.fail(w, r, 409, "Decision is no longer active for this router. Reload its history.")
		return
	}
	target := fmt.Sprintf("/ui/security/devices/%d/decisions", id)
	if p, err := strconv.Atoi(values.Get("page")); err == nil && p > 1 {
		target += fmt.Sprintf("?page=%d", p)
	}
	u.flashRedirect(w, r, target, "Operator decision revoked; history retained.")
}

type securityDecisionHistoryData struct {
	Device    domain.Device
	Decisions []sqlite.SecurityDecision
	Pager     pager
	Page      int
}

func (u *ui) securityDecisionHistory(w http.ResponseWriter, r *http.Request) {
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
	limit, offset, p := pageWindow(r, 25)
	rows, total, err := u.Store.SecurityDecisionHistory(r.Context(), id, limit, offset)
	if err != nil {
		u.fail(w, r, 500, "Cannot read decision history.")
		return
	}
	u.render(w, r, "security-decisions", u.newPage(r, "Operator decisions: "+dev.Name, securityDecisionHistoryData{dev, rows, newPagerAt(r.URL.Path, r.URL.Query(), p, limit, total), p}))
}

func (u *ui) securityDecisionEvidence(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	id, err := pathID(r)
	if err != nil {
		u.fail(w, r, 400, "Invalid device.")
		return
	}
	decisionID, err := strconv.ParseInt(chi.URLParam(r, "decision"), 10, 64)
	if err != nil || decisionID <= 0 {
		u.fail(w, r, 400, "Invalid decision.")
		return
	}
	body, err := u.Store.SecurityDecisionEvidence(r.Context(), id, decisionID)
	if err != nil {
		u.fail(w, r, 404, "Decision evidence not found for this router.")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="security-decision-%d.json"`, decisionID))
	_, _ = w.Write(body)
}
