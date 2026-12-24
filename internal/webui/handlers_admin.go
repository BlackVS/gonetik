package webui

import (
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/BlackVS/gonetik/internal/authtoken"
	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/fleet"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
)

type adminData struct {
	Tab               string
	Tokens            []sqlite.TokenInfo
	Groups            []adminGroup
	HasEmptyGroup     bool
	Credentials       []sqlite.CredentialInfo
	Devices           []string
	EventDevices      []domain.Device
	Retention         RetentionInfo
	SelectedRetention *sqlite.RetentionSelection
	NewToken          string // shown once right after minting
	Users             []userRow
	Require2FA        string
	Instance          instanceData
	Notifications     notificationData
}

type adminGroup struct {
	sqlite.DeviceGroup
	AvailableDevices []string
	MemberDevices    []domain.Device
}

// userRow is one account on the admin page's read-only authentication panel.
// User CRUD stays on the CLI this milestone: the page shows, the host
// mutates.
type userRow struct {
	Name      string
	Role      string
	TwoFA     string // none | totp | passkey | totp+passkey
	Disabled  bool
	LastLogin time.Time
}

func (u *ui) adminPage(w http.ResponseWriter, r *http.Request) {
	if !session(r).IsAdmin() {
		u.fail(w, r, http.StatusForbidden, "admin scope required")
		return
	}
	if r.URL.Query().Get("tab") == "certificates" {
		u.certificatesPage(w, r)
		return
	}
	if r.URL.Query().Get("tab") == "instance" {
		u.instancePage(w, r)
		return
	}
	if r.URL.Query().Get("tab") == "notifications" {
		u.notificationsPage(w, r)
		return
	}
	u.render(w, r, "admin", u.newPage(r, "Admin", u.adminData(r, "")))
}

func (u *ui) adminData(r *http.Request, newToken string) adminData {
	d := adminData{Retention: u.Retention, NewToken: newToken, Require2FA: u.Require2FA}
	d.Tab = r.URL.Query().Get("tab")
	if d.Tab != "access" && d.Tab != "backups" {
		d.Tab = "groups"
	}
	if strings.HasPrefix(r.URL.Path, "/ui/admin/tokens") || strings.HasPrefix(r.URL.Path, "/ui/admin/credentials") {
		d.Tab = "access"
	}
	if d.Tab == "backups" {
		if selected, err := u.Store.GetRetentionSelection(r.Context()); err == nil {
			d.SelectedRetention = &selected
		}
	}

	if d.Require2FA == "" {
		d.Require2FA = "off"
	}
	d.Tokens, _ = u.Store.ListTokens(r.Context())
	groups, _ := u.Store.ListGroups(r.Context())
	d.Credentials, _ = u.Store.ListCredentials(r.Context())
	devices, _ := u.Store.ListDevices(r.Context())
	if registerEventRoutes != nil && session(r).UserID > 0 && session(r).IsAdmin() {
		d.EventDevices = devices
	}
	if registerEventRoutes != nil {
		names := make(map[string]string, len(devices))
		for _, dev := range devices {
			names[fmt.Sprintf("events:%d:%s", dev.ID, dev.InstanceID)] = dev.Name
		}
		for i, tok := range d.Tokens {
			if !tok.Agent || len(tok.Scopes) == 0 {
				continue
			}
			labels := []string{"Agent · fleet: " + strings.TrimPrefix(tok.Scopes[0], "fleet:")}
			for _, key := range tok.Scopes[1:] {
				name := names[key]
				if name == "" {
					name = "removed device"
				}
				labels = append(labels, "logs: "+name)
			}
			d.Tokens[i].Scopes = labels
		}
	}
	for _, dev := range devices {
		d.Devices = append(d.Devices, dev.Name)
	}
	for _, group := range groups {
		if group.Members == 0 && !group.Automatic() {
			d.HasEmptyGroup = true
		}
		row := adminGroup{DeviceGroup: group}
		members, _ := u.Store.GroupDeviceIDs(r.Context(), group.ID)
		for _, dev := range devices {
			if members[dev.ID] {
				row.MemberDevices = append(row.MemberDevices, dev)
			} else {
				row.AvailableDevices = append(row.AvailableDevices, dev.Name)
			}
		}
		d.Groups = append(d.Groups, row)
	}
	if users, err := u.Store.ListUsers(r.Context()); err == nil {
		for _, usr := range users {
			row := userRow{Name: usr.Username, Role: usr.Role, TwoFA: "none",
				Disabled: usr.Disabled, LastLogin: usr.LastLogin}
			_, totpOn, _, _ := u.Store.UserTOTP(r.Context(), usr.ID)
			keys, _ := u.Store.CountPasskeys(r.Context(), usr.ID)
			switch {
			case totpOn && keys > 0:
				row.TwoFA = "totp+passkey"
			case totpOn:
				row.TwoFA = "totp"
			case keys > 0:
				row.TwoFA = "passkey"
			}
			d.Users = append(d.Users, row)
		}
	}
	return d
}

func (u *ui) tokenCreate(w http.ResponseWriter, r *http.Request) {
	if !u.needAdmin(w, r) {
		return
	}
	name := r.FormValue("name")
	if name == "" {
		u.fail(w, r, http.StatusBadRequest, "name is required")
		return
	}
	scopes := splitCSV(r.FormValue("scopes"))
	if len(scopes) == 0 {
		scopes = []string{"read"}
	}
	var expiresAt *time.Time
	if e := r.FormValue("expires"); e != "" {
		if d, err := time.ParseDuration(e); err == nil && d > 0 {
			t := time.Now().Add(d)
			expiresAt = &t
		}
	}
	tok := authtoken.Mint()
	if err := u.Store.CreateToken(r.Context(), name, authtoken.Hash(tok), scopes, expiresAt); err != nil {
		u.fail(w, r, http.StatusBadRequest, err.Error())
		return
	}
	u.audit(r, "token.create", 0, name)
	// Render the admin page with the secret shown once. render() — not the
	// bare content block: the mint form is a plain POST, so a content-only
	// response would land the browser on a stylesheet-less, sidebar-less
	// fragment. render() gives a full document here and, if the form ever
	// gains hx-post, the #page-retargeted fragment instead.
	u.render(w, r, "admin", u.newPage(r, "Admin", u.adminData(r, tok)))
}

func (u *ui) tokenRevoke(w http.ResponseWriter, r *http.Request) {
	if !u.needAdmin(w, r) {
		return
	}
	name := chi.URLParam(r, "name")
	if _, ok := u.confirmed(w, r, "token-revoke", fmt.Sprintf("Revoke API token %q?", name), "Clients using this token will lose access."); !ok {
		return
	}
	if err := u.Store.DeleteToken(r.Context(), name); err != nil {
		u.fail(w, r, http.StatusInternalServerError, "storage error")
		return
	}
	u.audit(r, "token.revoke", 0, name)
	redirectSeeOther(w, r, "/ui/admin?tab=access")
}

func (u *ui) groupCreate(w http.ResponseWriter, r *http.Request) {
	if !u.needAdmin(w, r) {
		return
	}
	name := strings.TrimSpace(r.FormValue("name"))
	if name == "" {
		u.fail(w, r, http.StatusBadRequest, "name is required")
		return
	}
	if _, err := u.Store.CreateGroup(r.Context(), name, r.FormValue("canary") != ""); err != nil {
		u.fail(w, r, http.StatusBadRequest, err.Error())
		return
	}
	u.audit(r, "group.create", 0, name)
	redirectSeeOther(w, r, "/ui/admin?tab=groups")
}

func (u *ui) groupDelete(w http.ResponseWriter, r *http.Request) {
	if !u.needAdmin(w, r) {
		return
	}
	summary := "Delete device group?"
	if r.FormValue("intent") == "" {
		rawID := chi.URLParam(r, "id")
		if rawID == "" {
			rawID = r.FormValue("group_id")
		}
		id, err := strconv.ParseInt(rawID, 10, 64)
		if err != nil || id <= 0 {
			u.fail(w, r, http.StatusBadRequest, "invalid group id")
			return
		}
		name, err := u.Store.GroupName(r.Context(), id)
		if err != nil {
			u.fail(w, r, http.StatusNotFound, "group not found")
			return
		}
		summary = fmt.Sprintf("Permanently delete device group %q?", name)
	}
	if _, ok := u.confirmed(w, r, "group-delete", summary, "The group must be empty. Existing campaign references to this canary group will be cleared."); !ok {
		return
	}
	rawID := chi.URLParam(r, "id")
	if rawID == "" {
		rawID = r.FormValue("group_id")
	}
	id, err := strconv.ParseInt(rawID, 10, 64)
	if err != nil || id <= 0 {
		u.fail(w, r, http.StatusBadRequest, "invalid id")
		return
	}
	if err := u.Store.DeleteGroup(r.Context(), id); err != nil {
		if errors.Is(err, sqlite.ErrGroupNotEmpty) || errors.Is(err, sqlite.ErrAutomaticGroup) {
			u.fail(w, r, http.StatusConflict, err.Error())
			return
		}
		u.fail(w, r, http.StatusInternalServerError, "storage error")
		return
	}
	u.audit(r, "group.delete", 0, "")
	redirectSeeOther(w, r, "/ui/admin?tab=groups")
}

func (u *ui) groupMembers(w http.ResponseWriter, r *http.Request) {
	if !u.needAdmin(w, r) {
		return
	}
	id, err := pathID(r)
	if err != nil {
		u.fail(w, r, http.StatusBadRequest, "invalid id")
		return
	}
	names := splitCSV(r.FormValue("add"))
	if r.Form.Has("device") {
		name := r.FormValue("device")
		if name == "" {
			u.fail(w, r, http.StatusBadRequest, "choose a device")
			return
		}
		names = []string{name}
	}
	for _, name := range names {
		dev, err := u.Store.DeviceByName(r.Context(), name)
		if err != nil {
			u.fail(w, r, http.StatusBadRequest, "device "+name+" not found")
			return
		}
		if err := u.Store.AddGroupMember(r.Context(), id, dev.ID); err != nil {
			u.fail(w, r, http.StatusBadRequest, err.Error())
			return
		}
	}
	u.audit(r, "group.members", 0, "")
	redirectSeeOther(w, r, "/ui/admin?tab=groups")
}

func (u *ui) groupMemberRemove(w http.ResponseWriter, r *http.Request) {
	if !u.needAdmin(w, r) {
		return
	}
	summary := "Remove device from group?"
	if r.FormValue("intent") == "" {
		groupID, err := pathID(r)
		if err != nil {
			u.fail(w, r, http.StatusBadRequest, "invalid group id")
			return
		}
		deviceID, err := strconv.ParseInt(r.FormValue("device_id"), 10, 64)
		if err != nil || deviceID <= 0 {
			u.fail(w, r, http.StatusBadRequest, "invalid device id")
			return
		}
		group, err := u.Store.GroupName(r.Context(), groupID)
		if err != nil {
			u.fail(w, r, http.StatusNotFound, "group not found")
			return
		}
		device, err := u.Store.GetDevice(r.Context(), deviceID)
		if err != nil {
			u.fail(w, r, http.StatusNotFound, "device not found")
			return
		}
		summary = fmt.Sprintf("Remove %q (%s) from group %q?", device.Name, device.Address, group)
	}
	if _, ok := u.confirmed(w, r, "group-member-remove", summary, "This removes the group membership. Future tasks targeting this group will use the updated membership."); !ok {
		return
	}
	id, err := pathID(r)
	if err != nil {
		u.fail(w, r, http.StatusBadRequest, "invalid group id")
		return
	}
	deviceID, err := strconv.ParseInt(r.FormValue("device_id"), 10, 64)
	if err != nil || deviceID <= 0 {
		u.fail(w, r, http.StatusBadRequest, "invalid device id")
		return
	}
	removed, err := u.Store.RemoveGroupMember(r.Context(), id, deviceID)
	if errors.Is(err, sqlite.ErrAutomaticGroup) {
		u.fail(w, r, http.StatusBadRequest, err.Error())
		return
	}
	if err != nil {
		u.fail(w, r, http.StatusInternalServerError, "storage error")
		return
	}
	if !removed {
		u.fail(w, r, http.StatusNotFound, "group member not found")
		return
	}
	u.audit(r, "group.member.remove", deviceID, fmt.Sprintf("group_id=%d", id))
	redirectSeeOther(w, r, "/ui/admin?tab=groups")
}

func (u *ui) credentialCreate(w http.ResponseWriter, r *http.Request) {
	if !u.needEngine(w, r) || !u.needAdmin(w, r) {
		return
	}
	if u.Engine.Box == nil {
		u.fail(w, r, http.StatusServiceUnavailable, "secret store unavailable")
		return
	}
	name := r.FormValue("name")
	user := r.FormValue("username")
	if name == "" || user == "" {
		u.fail(w, r, http.StatusBadRequest, "name and username are required")
		return
	}
	if _, err := fleet.CreateCredential(r.Context(), u.Store, u.Engine.Box, name, fleet.CredentialSpec{
		Username: user, Password: r.FormValue("password"), KeyPEM: r.FormValue("key_pem"),
	}); err != nil {
		u.fail(w, r, http.StatusBadRequest, err.Error())
		return
	}
	u.audit(r, "credential.create", 0, name)
	redirectSeeOther(w, r, "/ui/admin?tab=access")
}

func (u *ui) credentialRotate(w http.ResponseWriter, r *http.Request) {
	if !u.needEngine(w, r) || !u.needAdmin(w, r) {
		return
	}
	id, err := pathID(r)
	if err != nil {
		u.fail(w, r, http.StatusBadRequest, "invalid id")
		return
	}
	spec := fleet.CredentialSpec{
		Username: r.FormValue("username"), Password: r.FormValue("password"), KeyPEM: r.FormValue("key_pem"),
	}
	if spec.Password == "" && spec.KeyPEM == "" {
		u.fail(w, r, http.StatusBadRequest, "provide a new password or key")
		return
	}
	if err := fleet.UpdateCredentialSecret(r.Context(), u.Store, u.Engine.Box, id, spec); err != nil {
		u.fail(w, r, http.StatusBadRequest, err.Error())
		return
	}
	u.audit(r, "credential.update", 0, strconv.FormatInt(id, 10))
	redirectSeeOther(w, r, "/ui/admin?tab=access")
}

func (u *ui) credentialDelete(w http.ResponseWriter, r *http.Request) {
	if !u.needAdmin(w, r) {
		return
	}
	id, err := pathID(r)
	if err != nil {
		u.fail(w, r, http.StatusBadRequest, "invalid id")
		return
	}
	n, err := u.Store.DevicesUsingCredential(r.Context(), id)
	if err != nil {
		u.fail(w, r, http.StatusInternalServerError, "storage error")
		return
	}
	if n > 0 {
		u.fail(w, r, http.StatusConflict, "credential is in use; reassign devices first")
		return
	}
	name, err := u.Store.CredentialName(r.Context(), id)
	if err != nil {
		u.fail(w, r, http.StatusNotFound, "credential not found")
		return
	}
	if _, ok := u.confirmed(w, r, "credential-delete", fmt.Sprintf("Permanently delete credential %q?", name), "This deletes the stored login credentials. To use them again, you will need to add them again."); !ok {
		return
	}
	if err := u.Store.DeleteCredential(r.Context(), id); err != nil {
		u.fail(w, r, http.StatusInternalServerError, "storage error")
		return
	}
	u.audit(r, "credential.delete", 0, strconv.FormatInt(id, 10))
	redirectSeeOther(w, r, "/ui/admin?tab=access")
}
