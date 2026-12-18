package webui

import (
	"errors"
	"fmt"
	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/selfupdate"
	"net/http"
	"os"
	"strconv"
	"time"

	"github.com/BlackVS/gonetik/internal/config"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
)

type instanceData struct {
	ManagedTLS                  string
	TemporaryTLS                bool
	CurrentTLS                  selfupdate.TLSInfo
	NextTLS                     selfupdate.TLSPreview
	Saved                       sqlite.InstanceURL
	ActiveURL, HostURL, NextURL string
	Managed, Pending            bool
	Backup                      instanceBackupData
	Upgrade                     upgradePageData
}

func (u *ui) instancePage(w http.ResponseWriter, r *http.Request) {
	saved, err := u.Store.GetInstanceURL(r.Context())
	if err != nil {
		u.fail(w, r, http.StatusInternalServerError, "Could not load instance settings.")
		return
	}
	d := instanceData{Saved: saved, ActiveURL: u.ExternalURL, HostURL: u.HostExternalURL, Managed: u.ExternalURLManaged}
	d.NextURL = d.HostURL
	if !d.Managed && saved.PublicURL != "" {
		d.NextURL = saved.PublicURL
	}
	d.Pending = d.NextURL != d.ActiveURL
	d.Backup = u.instanceBackup()
	d.Upgrade = u.upgradeData(r)
	u.render(w, r, "admin", u.newPage(r, "Instance settings", adminData{Tab: "instance", Instance: d}))
}

func (u *ui) instanceURLSave(w http.ResponseWriter, r *http.Request) {
	if !u.needAdmin(w, r) {
		return
	}
	if u.ExternalURLManaged {
		u.fail(w, r, http.StatusForbidden, "The public URL is managed by the host environment.")
		return
	}
	if r.FormValue("acknowledge") != "1" {
		u.fail(w, r, http.StatusBadRequest, "Confirm the restart and login implications before saving.")
		return
	}
	revision, err := strconv.ParseInt(r.FormValue("revision"), 10, 64)
	if err != nil || revision < 0 {
		u.fail(w, r, http.StatusBadRequest, "Invalid settings revision; reload this page.")
		return
	}
	value, err := config.NormalizeInstanceURL(r.FormValue("public_url"))
	if err != nil {
		u.fail(w, r, http.StatusBadRequest, err.Error())
		return
	}
	err = u.Store.SaveInstanceURL(r.Context(), value, revision, session(r).Actor)
	if errors.Is(err, sqlite.ErrInstanceURLConflict) {
		u.fail(w, r, http.StatusConflict, "Instance settings changed. Reload before saving.")
		return
	}
	if err != nil {
		u.fail(w, r, http.StatusInternalServerError, "Could not save instance settings.")
		return
	}
	u.flashRedirect(w, r, "/ui/admin?tab=instance", "Instance URL saved for the next service start. The running URL is unchanged.")
}

func (u *ui) pendingTLS(r *http.Request) selfupdate.TLSPreview {
	if len(u.ServerLeaf) == 0 {
		return selfupdate.TLSPreview{}
	}
	p, err := u.TLSCall(r.Context(), "")
	if err != nil || p.ID == "" || time.Now().After(p.Until) || p.URL != u.ExternalURL || p.Current != (selfupdate.TLSPreview{DER: u.ServerLeaf}).Info().SHA256 {
		return selfupdate.TLSPreview{}
	}
	return p
}

func (u *ui) tlsDownload(w http.ResponseWriter, r *http.Request) {
	if !u.needAdmin(w, r) {
		return
	}
	p := selfupdate.TLSPreview{DER: u.ServerLeaf}
	name := "gonetik-current.crt"
	if r.URL.Query().Has("preview") {
		p = u.pendingTLS(r)
		if p.ID == "" || p.ID != r.URL.Query().Get("preview") {
			u.fail(w, r, 409, "The certificate preview has changed or expired.")
			return
		}
		name = "gonetik-next.crt"
	}
	data := p.PEM()
	if len(data) == 0 {
		u.fail(w, r, 404, "The active certificate is unavailable.")
		return
	}
	w.Header().Set("Content-Type", "application/x-pem-file")
	w.Header().Set("Content-Disposition", "attachment; filename="+name)
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(data)
}

func (u *ui) tlsConfirm(w http.ResponseWriter, r *http.Request) {
	if !u.needAdmin(w, r) {
		return
	}
	p := u.pendingTLS(r)
	if p.ID == "" || r.FormValue("intent") == "" && r.FormValue("preview") != p.ID {
		u.fail(w, r, 409, "The certificate preview has changed or expired. Refresh Certificates.")
		return
	}
	info := p.Info()
	v, ok := u.confirmed(w, r, "instance-tls", "Replace the HTTPS certificate for "+p.URL+" with SHA-256 "+info.SHA256+"?", "Gonetik will restart. Verify the result in the host terminal before reconnecting. Update client trust if needed.")
	if !ok {
		return
	}
	if v.Get("preview") != p.ID {
		u.fail(w, r, 409, "The certificate changed. Review the new preview.")
		return
	}
	if err := u.Store.AppendAudit(r.Context(), domain.AuditEntry{Actor: session(r).Actor, Action: "instance.tls.requested", Detail: fmt.Sprintf("{\"sha256\":%q}", info.SHA256), Mutating: true}); err != nil {
		u.fail(w, r, 500, "Could not audit this request. No replacement was requested.")
		return
	}
	if _, err := u.TLSCall(r.Context(), p.ID); err != nil {
		u.fail(w, r, 409, "Confirmation could not be verified. Check the host terminal before retrying.")
		return
	}
	w.Header().Set("HX-Retarget", "#instance-tls")
	w.Header().Set("HX-Reswap", "outerHTML")
	u.renderPageBlock(w, "admin", "tls-requested", u.newPage(r, "HTTPS certificate", nil))
}

type tlsMethod struct {
	ID, Label                            string
	Active, Prepared, Selected, ReadOnly bool
}

func (d instanceData) TLSMethods() []tlsMethod {
	active := "provided"
	if d.CurrentTLS.Mode == "Self-signed" {
		active = "self"
	}
	if d.ManagedTLS != "" {
		active = d.ManagedTLS
	}
	prepared := ""
	if d.NextTLS.ID != "" {
		prepared = d.NextTLS.Challenge
		if prepared == "" {
			prepared = "provided"
			if d.NextTLS.Info().Mode == "Self-signed" {
				prepared = "self"
			}
		}
	}
	var result []tlsMethod
	for _, m := range []tlsMethod{{ID: "self", Label: "Self-signed"}, {ID: "provided", Label: "Custom certificate"}, {ID: "http-01", Label: "Let’s Encrypt HTTP-01"}, {ID: "dns-01", Label: "Let’s Encrypt DNS-01"}} {
		m.Active = m.ID == active
		m.ReadOnly = binaryEdition() == "Community" && m.ID != "self"
		if m.ReadOnly && !m.Active {
			continue
		}
		m.Prepared = m.ID == prepared && !m.ReadOnly
		m.Selected = m.Prepared || prepared == "" && m.Active
		result = append(result, m)
	}
	return result
}

func (d *instanceData) applyRenewalMarker(marker string) {
	if d.CurrentTLS.SHA256 == "" {
		return
	}
	for _, ch := range []string{"http-01", "dns-01"} {
		active := d.CurrentTLS.SHA256 + " " + ch
		switch marker {
		case active:
			if d.CurrentTLS.Mode != "Self-signed" {
				d.ManagedTLS = ch
				d.CurrentTLS.Mode = "Let's Encrypt (" + ch + ", automatic renewal configured)"
			}
		case active + " temporary":
			if d.CurrentTLS.Mode == "Self-signed" {
				d.ManagedTLS = ch
				d.TemporaryTLS = true
				d.CurrentTLS.Mode = "Temporary self-signed certificate"
			}
		}
	}
}

func (u *ui) certificatesPage(w http.ResponseWriter, r *http.Request) {
	var d instanceData
	d.CurrentTLS = selfupdate.TLSPreview{DER: u.ServerLeaf}.Info()
	if b, e := os.ReadFile("/etc/gonetik/tls/renewal-mode"); e == nil {
		d.applyRenewalMarker(string(b))
	}
	d.NextTLS = u.pendingTLS(r)
	u.render(w, r, "admin", u.newPage(r, "Certificates", adminData{Tab: "certificates", Instance: d}))
}
