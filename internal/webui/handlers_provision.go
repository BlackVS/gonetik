package webui

import (
	"fmt"
	"net"
	"net/http"
	"net/netip"

	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/fleet"
)

type provisionData struct {
	AllowReboot           bool
	Device                domain.Device
	From, Script, Problem string
}

func (u *ui) deviceProvision(w http.ResponseWriter, r *http.Request) {
	if !u.needAdmin(w, r) || !u.needEngine(w, r) {
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	id, err := pathID(r)
	if err != nil {
		u.fail(w, r, http.StatusBadRequest, "invalid id")
		return
	}
	dev, err := u.Store.GetDevice(r.Context(), id)
	if err != nil {
		u.fail(w, r, http.StatusNotFound, "device not found")
		return
	}
	d := provisionData{Device: dev, From: r.FormValue("from"), AllowReboot: r.FormValue("allow_reboot") == "1"}
	if r.Method == http.MethodGet && !r.URL.Query().Has("from") {
		d.From = provisionSourceDefault(r)
	}
	if profile := r.FormValue("profile"); profile != "" && profile != "backup-binary" {
		u.fail(w, r, http.StatusBadRequest, "Provisioning now includes configuration exports and binary backups. Reload this page and generate a new script.")
		return
	}
	if u.Engine.Box == nil {
		d.Problem = "Credential storage is unavailable."
	} else {
		mgr := &fleet.Manager{Store: u.Store, Box: u.Engine.Box}
		pub, username, keyErr := mgr.PublicKey(r.Context(), dev)
		if keyErr != nil {
			d.Problem = "This device needs a stored SSH key credential. Add a device with Generate SSH key, or assign a key credential before generating setup."
		} else if r.Method == http.MethodPost {
			d.Script, err = fleet.ProvisionScript(pub, username, fleet.ProvisionOptions{Profile: "backup-binary", FromCIDR: d.From, AllowReboot: d.AllowReboot})
			if err != nil {
				u.fail(w, r, http.StatusBadRequest, err.Error())
				return
			}
			u.audit(r, "device.provision_script", id, "backup-binary")
			if r.FormValue("download") == "1" {
				w.Header().Set("Content-Type", "text/plain; charset=utf-8")
				w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="gonetik-provision-%d.rsc"`, id))
				_, _ = w.Write([]byte(d.Script))
				return
			}
		}
	}
	u.render(w, r, "provision", u.newPage(r, "Provision for Gonetik", d))
}

func provisionSourceDefault(r *http.Request) string {
	local, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr)
	if !ok {
		return ""
	}
	addr, err := netip.ParseAddrPort(local.String())
	if err != nil {
		return ""
	}
	ip := addr.Addr().Unmap()
	if !ip.IsGlobalUnicast() || ip.IsLoopback() || ip.Zone() != "" {
		return ""
	}
	return netip.PrefixFrom(ip, ip.BitLen()).String()
}
