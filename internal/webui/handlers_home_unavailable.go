//go:build !gonetik_home && !gonetik_pro

package webui

import (
	"github.com/BlackVS/gonetik/internal/capability"
	"github.com/BlackVS/gonetik/internal/domain"
	"net/http"
)

func (u *ui) changes(w http.ResponseWriter, r *http.Request) { u.unavailable(w, r, capability.Changes) }

func (u *ui) changePage(w http.ResponseWriter, r *http.Request) {
	u.unavailable(w, r, capability.Changes)
}

func (u *ui) changeDevicesFragment(w http.ResponseWriter, r *http.Request) {
	u.unavailable(w, r, capability.Changes)
}

func (u *ui) changeCreate(w http.ResponseWriter, r *http.Request) {
	u.unavailable(w, r, capability.Changes)
}

func (u *ui) changePreview(w http.ResponseWriter, r *http.Request) {
	u.unavailable(w, r, capability.Changes)
}

func (u *ui) changeApply(w http.ResponseWriter, r *http.Request) {
	u.unavailable(w, r, capability.Changes)
}

func (u *ui) changeRollback(w http.ResponseWriter, r *http.Request) {
	u.unavailable(w, r, capability.Changes)
}

func (u *ui) firewallPage(w http.ResponseWriter, r *http.Request) {
	u.unavailable(w, r, capability.Firewall)
}

func (u *ui) firewallCell(w http.ResponseWriter, r *http.Request) {
	u.unavailable(w, r, capability.Firewall)
}

func (u *ui) firewallSimulate(w http.ResponseWriter, r *http.Request) {
	u.unavailable(w, r, capability.Firewall)
}

func (u *ui) firewallZonePage(w http.ResponseWriter, r *http.Request) {
	u.unavailable(w, r, capability.Firewall)
}

func (u *ui) firewallGroupPage(w http.ResponseWriter, r *http.Request) {
	u.unavailable(w, r, capability.Firewall)
}

func (u *ui) firewallRevisionPage(w http.ResponseWriter, r *http.Request) {
	u.unavailable(w, r, capability.Firewall)
}

func (u *ui) firewallDeviceDrift(w http.ResponseWriter, r *http.Request) {
	u.unavailable(w, r, capability.Firewall)
}

func (u *ui) firewallPlan(w http.ResponseWriter, r *http.Request) {
	u.unavailable(w, r, capability.Firewall)
}

func (u *ui) firewallImport(w http.ResponseWriter, r *http.Request) {
	u.unavailable(w, r, capability.Firewall)
}

func (u *ui) firewallAddMember(w http.ResponseWriter, r *http.Request) {
	u.unavailable(w, r, capability.Firewall)
}

func (u *ui) firewallRemoveMember(w http.ResponseWriter, r *http.Request) {
	u.unavailable(w, r, capability.Firewall)
}

func (u *ui) firewallBind(w http.ResponseWriter, r *http.Request) {
	u.unavailable(w, r, capability.Firewall)
}

func (u *ui) firewallUnbind(w http.ResponseWriter, r *http.Request) {
	u.unavailable(w, r, capability.Firewall)
}

func (u *ui) wgAddPeer(w http.ResponseWriter, r *http.Request) {
	u.unavailable(w, r, capability.WireGuard)
}

func (u *ui) wgTogglePeer(w http.ResponseWriter, r *http.Request) {
	u.unavailable(w, r, capability.WireGuard)
}

func (u *ui) wgRemovePeer(w http.ResponseWriter, r *http.Request) {
	u.unavailable(w, r, capability.WireGuard)
}

func (u *ui) notificationsPage(w http.ResponseWriter, r *http.Request) {
	if !u.needAdmin(w, r) || !u.needEngine(w, r) {
		return
	}
	states, err := u.Store.NotificationChannelStates(r.Context())
	if err != nil {
		u.fail(w, r, 500, "Could not read notification state.")
		return
	}
	data := notificationData{}
	data.UnknownFields, err = u.Engine.NotificationUnknownFields(r.Context())
	if err != nil {
		u.fail(w, r, 500, "Could not inspect preserved notification settings.")
		return
	}
	for _, state := range states {
		if state.Suspended {
			data.Suspensions = append(data.Suspensions, state.Channel)
		}
	}
	u.render(w, r, "admin", u.newPage(r, "Notification settings", adminData{Tab: "notifications", Notifications: data}))
}

func (u *ui) notificationsSave(w http.ResponseWriter, r *http.Request) {
	u.unavailable(w, r, capability.Email)
}

func (u *ui) notificationConnectionTest(w http.ResponseWriter, r *http.Request) {
	u.unavailable(w, r, capability.Email)
}

func (u *ui) notificationTest(w http.ResponseWriter, r *http.Request) {
	u.unavailable(w, r, capability.Email)
}

func (u *ui) passkeyLoginBegin(w http.ResponseWriter, r *http.Request) {
	u.unavailable(w, r, capability.Passkey)
}

func (u *ui) passkeyLoginFinish(w http.ResponseWriter, r *http.Request) {
	u.unavailable(w, r, capability.Passkey)
}

func (u *ui) passkeyStepUpBegin(w http.ResponseWriter, r *http.Request) {
	u.unavailable(w, r, capability.Passkey)
}

func (u *ui) passkeyStepUpFinish(w http.ResponseWriter, r *http.Request) {
	u.unavailable(w, r, capability.Passkey)
}

func (u *ui) passkeyRegisterBegin(w http.ResponseWriter, r *http.Request) {
	u.unavailable(w, r, capability.Passkey)
}

func (u *ui) passkeyRegisterFinish(w http.ResponseWriter, r *http.Request) {
	u.unavailable(w, r, capability.Passkey)
}

func (u *ui) securityKeyRegisterBegin(w http.ResponseWriter, r *http.Request) {
	u.unavailable(w, r, capability.Passkey)
}

func (u *ui) securityKeyRegisterFinish(w http.ResponseWriter, r *http.Request) {
	u.unavailable(w, r, capability.Passkey)
}

func (u *ui) passkeyRename(w http.ResponseWriter, r *http.Request) {
	u.unavailable(w, r, capability.Passkey)
}

func (u *ui) passkeyDelete(w http.ResponseWriter, r *http.Request) {
	u.unavailable(w, r, capability.Passkey)
}
func (u *ui) populateDeviceManagement(r *http.Request, d *deviceDetail) {}

func (u *ui) notificationResume(w http.ResponseWriter, r *http.Request) {
	u.unavailable(w, r, capability.Email)
}

func (u *ui) deviceDoHRepair(w http.ResponseWriter, r *http.Request) {
	u.unavailable(w, r, capability.Changes)
}

func (u *ui) deviceDoHProvider(w http.ResponseWriter, r *http.Request) {
	u.unavailable(w, r, capability.Changes)
}

func (u *ui) deviceDNSFlush(w http.ResponseWriter, r *http.Request, dev domain.Device) {
	u.unavailable(w, r, capability.Changes)
}
