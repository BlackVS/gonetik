package webui

import (
	"errors"
	"net/http"
	"strconv"

	"github.com/BlackVS/gonetik/internal/config"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
)

type instanceData struct {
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
