package webui

import (
	"context"
	"crypto/sha256"
	"fmt"
	"html/template"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/fleet"
	"github.com/BlackVS/gonetik/internal/jobs"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
	"github.com/skip2/go-qrcode"
)

const devicesPageSize = 100

type devicesData struct {
	Filter  string
	Groups  []sqlite.DeviceGroup
	Devices []domain.Device
	Pager   pager
	Sort    map[string]sortLink
}

// sortLink is one sortable column header: the toggle URL, the ▲/▼ indicator
// and the aria-sort value (both empty for inactive columns).
type sortLink struct {
	URL, Ind, Aria string
}

// deviceSortKeys mirrors the store's whitelist so an unknown ?sort= yields
// the default view instead of a half-applied one.
var deviceSortKeys = map[string]bool{"name": true, "status": true, "version": true, "last_seen": true}

func (u *ui) devices(w http.ResponseWriter, r *http.Request) {
	sortKey := r.URL.Query().Get("sort")
	desc := r.URL.Query().Get("dir") == "desc"
	if !deviceSortKeys[sortKey] {
		sortKey, desc = "name", false
	}
	filter := r.URL.Query().Get("filter")
	switch filter {
	case "", "up", "unreachable", "updates":
	default:
		u.fail(w, r, http.StatusBadRequest, "invalid device filter")
		return
	}
	limit, offset, pageN := pageWindow(r, devicesPageSize)
	devices, total, err := u.Store.ListDevicesPageFiltered(r.Context(), sortKey, desc, limit, offset, filter)
	if err != nil {
		u.fail(w, r, http.StatusInternalServerError, "storage error")
		return
	}
	groups, err := u.Store.ListExplicitGroups(r.Context())
	if err != nil {
		u.fail(w, r, http.StatusInternalServerError, "storage error")
		return
	}
	links := sortLinks(sortKey, desc)
	if filter != "" {
		for key, link := range links {
			link.URL += "&filter=" + filter
			links[key] = link
		}
	}
	u.render(w, r, "devices", u.newPage(r, "Devices", devicesData{
		Devices: devices, Groups: groups, Filter: filter,
		Pager: newPager(r, pageN, devicesPageSize, total),
		Sort:  links,
	}))
}

// sortLinks builds the header links for the devices table. Sorting resets to
// page 1 (the pager preserves sort instead).
func sortLinks(current string, desc bool) map[string]sortLink {
	out := map[string]sortLink{}
	for _, key := range []string{"name", "status", "version", "last_seen"} {
		l := sortLink{URL: fmt.Sprintf("/ui/devices?sort=%s&dir=asc", key)}
		if key == current {
			if desc {
				l.Ind, l.Aria = "▼", "descending"
			} else {
				l.Ind, l.Aria = "▲", "ascending"
				l.URL = fmt.Sprintf("/ui/devices?sort=%s&dir=desc", key)
			}
		}
		out[key] = l
	}
	return out
}

type deviceDetail struct {
	SSHIdentity *sqlite.SSHIdentityChange
	updateTabData
	UpdateTab           bool
	BinaryTab           bool
	DNSTab              bool
	ProbeLimit          int
	ProbeNames          string
	ProbeOpen           bool
	ForwardNames        []string
	ProbeUnavailable    bool
	CertificateTab      bool
	LogTab, LogsEnabled bool
	Groups              []sqlite.DeviceGroup
	GroupIDs            map[int64]bool
	Device              domain.Device
	Snaps               []domain.ConfigSnapshot
	Backups             []domain.BinaryBackup
	WG                  []wgIfaceView
	HasKey              bool // engine holds the master key (restore/WG possible)
	SnapPrev            map[int64]int64
}

type wgIfaceView struct {
	Profile domain.WGProfile
	Peers   []domain.WGPeer
}

func (u *ui) devicePage(w http.ResponseWriter, r *http.Request) {
	if r.URL.Query().Get("tab") == "audit" {
		u.deviceAuditFragment(w, r)
		return
	}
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
	dd := deviceDetail{Device: dev, HasKey: u.Engine != nil && u.Engine.Box != nil}
	dd.SSHIdentity, err = u.Store.SSHIdentityChange(r.Context(), id)
	if err != nil {
		u.fail(w, r, http.StatusInternalServerError, "cannot read SSH identity evidence")
		return
	}
	dd.LogsEnabled = registerEventRoutes != nil && session(r).UserID > 0 && session(r).IsAdmin()
	dd.LogTab = dd.LogsEnabled && r.URL.Query().Get("tab") == "logs"
	dd.CertificateTab = r.URL.Query().Get("tab") == "certificates" && session(r).IsAdmin() && hasCapability("configuration.changes")
	dd.DNSTab = r.URL.Query().Get("tab") == "dns" && session(r).IsAdmin()
	if session(r).IsAdmin() {
		dd.ProbeOpen = dd.DNSTab && r.URL.Query().Get("dns-settings") == "open"
		dd.ProbeLimit = jobs.DNSProbeLimit
		raw, readErr := u.Store.DNSProbes(r.Context(), id)
		names, parseErr := jobs.ParseDNSProbes(raw)
		dd.ProbeUnavailable = readErr != nil || parseErr != nil
		if !dd.ProbeUnavailable {
			dd.ProbeNames = raw
			dd.ForwardNames = names
		}
	}
	dd.BinaryTab = r.URL.Query().Get("tab") == "binary"
	dd.UpdateTab = r.URL.Query().Get("tab") == "update"
	dd.updateTabData = savedUpdateTab(dev, "")
	dd.Groups, err = u.Store.ListGroups(r.Context())
	if err != nil {
		u.fail(w, r, http.StatusInternalServerError, "storage error")
		return
	}
	dd.GroupIDs, err = u.Store.DeviceGroupIDs(r.Context(), id)
	if err != nil {
		u.fail(w, r, http.StatusInternalServerError, "storage error")
		return
	}
	dd.Snaps, _ = u.Store.ListSnapshots(r.Context(), id, 50)
	dd.SnapPrev = u.prevSnapMap(r, dd.Snaps)
	dd.Backups, _ = u.Store.ListBinaryBackups(r.Context(), id, 50)
	u.populateDeviceManagement(r, &dd)
	u.render(w, r, "device", u.newPage(r, dev.Name, dd))
}

// The page is newest-first for one device. Only the oldest visible row
// of each export mode can need a predecessor outside this page.
func (u *ui) prevSnapMap(r *http.Request, snaps []domain.ConfigSnapshot) map[int64]int64 {
	m := make(map[int64]int64)
	last := make(map[bool]int64)
	for _, s := range snaps {
		if newer := last[s.Sensitive]; newer != 0 {
			m[newer] = s.ID
		}
		last[s.Sensitive] = s.ID
	}
	for _, id := range last {
		if prev, err := u.Store.PreviousSnapshotID(r.Context(), id); err == nil && prev != 0 {
			m[id] = prev
		}
	}
	return m
}

func (u *ui) deviceSnapshotsFragment(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r)
	if err != nil {
		u.fail(w, r, http.StatusBadRequest, "invalid id")
		return
	}
	snaps, _ := u.Store.ListSnapshots(r.Context(), id, 50)
	dev, _ := u.Store.GetDevice(r.Context(), id)
	u.renderPageBlock(w, "device", "snapshots-table",
		u.newPage(r, dev.Name, deviceDetail{Device: dev, Snaps: snaps, SnapPrev: u.prevSnapMap(r, snaps)}))
}

func (u *ui) deviceBinaryBackupsFragment(w http.ResponseWriter, r *http.Request) {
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
	backups, err := u.Store.ListBinaryBackups(r.Context(), id, 50)
	if err != nil {
		u.fail(w, r, http.StatusInternalServerError, "storage error")
		return
	}
	u.renderPageBlock(w, "device", "binbackups-table", u.newPage(r, dev.Name,
		deviceDetail{Device: dev, Backups: backups, HasKey: u.Engine != nil && u.Engine.Box != nil}))
}

func (u *ui) deviceAdd(w http.ResponseWriter, r *http.Request) {
	if !u.needEngine(w, r) || !u.needAdmin(w, r) {
		return
	}
	port, _ := strconv.Atoi(r.FormValue("port"))
	var tags []string
	if t := strings.TrimSpace(r.FormValue("tags")); t != "" {
		tags = splitCSV(t)
	}
	params := fleet.AddDeviceParams{
		Name: r.FormValue("name"), Address: r.FormValue("address"), Port: port, Tags: tags,
	}
	groups, err := deviceGroupSelection(r)
	if err != nil {
		u.fail(w, r, http.StatusBadRequest, err.Error())
		return
	}
	params.GroupIDs = groups
	if user := r.FormValue("username"); user != "" {
		params.Credential = fleet.CredentialSpec{
			Username: user, Password: r.FormValue("password"), KeyPEM: r.FormValue("key_pem"),
		}
	}
	if r.FormValue("generate_key") == "1" {
		if params.Credential.Username == "" || params.Credential.Password != "" || params.Credential.KeyPEM != "" {
			u.fail(w, r, http.StatusBadRequest, "Generating a key requires a username and empty password and private key fields.")
			return
		}
		key, err := fleet.GenerateSSHKey()
		if err != nil {
			u.fail(w, r, http.StatusInternalServerError, "key generation failed")
			return
		}
		params.Credential.KeyPEM = key
	}
	devID, _, err := fleet.AddDevice(r.Context(), u.Store, u.Engine.Box, params)
	if err != nil {
		u.fail(w, r, http.StatusBadRequest, err.Error())
		return
	}
	u.audit(r, "device.add", devID, params.Name)
	if r.FormValue("generate_key") == "1" {
		u.flashRedirect(w, r, fmt.Sprintf("/ui/devices/%d/setup", devID), "Device added with a dedicated SSH key. Generate its Gonetik provisioning script below.")
		return
	}
	u.flashRedirect(w, r, fmt.Sprintf("/ui/devices/%d", devID), "Device added.")
}

func (d deviceDetail) Endpoint() string {
	return net.JoinHostPort(d.Device.Address, strconv.Itoa(d.Device.Port))
}

func (d deviceDetail) EndpointVersion() string {
	return fmt.Sprintf("%x", sha256.Sum256([]byte(d.Device.InstanceID+"\x00"+d.Endpoint())))
}

var deviceHostLabel = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)

func validDeviceHost(host string) bool {
	if net.ParseIP(host) != nil {
		return true
	}
	if len(host) > 253 || strings.Trim(host, "0123456789.") == "" {
		return false
	}
	for _, label := range strings.Split(strings.TrimSuffix(host, "."), ".") {
		if !deviceHostLabel.MatchString(label) {
			return false
		}
	}
	return true
}

func (u *ui) deviceEdit(w http.ResponseWriter, r *http.Request) {
	if !u.needAdmin(w, r) {
		return
	}
	id, err := pathID(r)
	if err != nil {
		u.fail(w, r, http.StatusBadRequest, "invalid id")
		return
	}
	if err := r.ParseForm(); err != nil {
		u.fail(w, r, http.StatusBadRequest, "Invalid device form.")
		return
	}
	f := r.PostForm
	back := fmt.Sprintf("/ui/devices/%d", id)
	if f.Has("tags") && !f.Has("address") && !f.Has("port") && !f.Has("endpoint_version") {
		if err := u.Store.SetDeviceTags(r.Context(), id, splitCSV(f.Get("tags"))); err != nil {
			u.fail(w, r, http.StatusInternalServerError, "storage error")
			return
		}
		u.audit(r, "device.update", id, "")
		redirectSeeOther(w, r, back)
		return
	}
	if len(f["address"]) != 1 || len(f["port"]) != 1 || len(f["endpoint_version"]) != 1 || f.Has("tags") {
		u.fail(w, r, http.StatusBadRequest, "Submit one address and SSH port together.")
		return
	}
	addr := strings.TrimSpace(f.Get("address"))
	if !validDeviceHost(addr) {
		u.fail(w, r, http.StatusBadRequest, "Enter an IP address or DNS hostname without a port or brackets.")
		return
	}
	raw := f.Get("port")
	port, err := strconv.ParseUint(raw, 10, 16)
	if err != nil || len(raw) > 5 || port == 0 {
		u.fail(w, r, http.StatusBadRequest, "Enter an SSH port from 1 to 65535.")
		return
	}
	dev, err := u.Store.GetDevice(r.Context(), id)
	if err != nil {
		u.fail(w, r, http.StatusNotFound, "Device not found.")
		return
	}
	if f.Get("endpoint_version") != (deviceDetail{Device: dev}).EndpointVersion() {
		u.fail(w, r, http.StatusConflict, "Device or address changed. Reload before editing.")
		return
	}
	if err := u.Store.EditDeviceEndpoint(r.Context(), dev, addr, int(port), session(r).Actor); err != nil {
		u.fail(w, r, http.StatusConflict, "Could not save the address. Reload and check the current device.")
		return
	}
	u.flashRedirect(w, r, back, "Address and SSH port saved. Refresh device facts to check connectivity.")
}

func (u *ui) deviceBackup(w http.ResponseWriter, r *http.Request) {
	u.deviceEnqueue(w, r, domain.JobConfigBackup)
}
func (u *ui) deviceBinaryBackup(w http.ResponseWriter, r *http.Request) {
	u.deviceEnqueue(w, r, domain.JobBinaryBackup)
}

func (u *ui) deviceEnqueue(w http.ResponseWriter, r *http.Request, kind domain.JobKind) {
	if !u.needEngine(w, r) || !u.needAdmin(w, r) {
		return
	}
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
	label := "config"
	detail := "Gonetik will connect to the router, export its current configuration and record the result in backup history. Follow the queued run in Runs."
	if kind == domain.JobBinaryBackup {
		label = "binary"
		detail = "Gonetik will connect to the router, create a RouterOS binary backup and store the encrypted backup. Follow the queued run in Runs."
	}
	// This optional choice is made in the confirmation dialog itself.
	protected := r.FormValue("intent") != "" && r.FormValue("protect_backup") == "1"
	if _, ok := u.confirmed(w, r, string(kind)+"-create",
		fmt.Sprintf("Create a %s backup of %q (%s) now?", label, dev.Name, dev.Address), detail); !ok {
		return
	}
	var enqueueErr error
	if protected {
		_, _, enqueueErr = u.Engine.EnqueueProtectedBackup(r.Context(), kind, id)
	} else {
		_, _, enqueueErr = u.Engine.Enqueue(r.Context(), kind, id, 0)
	}
	if enqueueErr != nil {
		u.fail(w, r, http.StatusInternalServerError, "enqueue error")
		return
	}
	u.audit(r, string(kind)+".enqueue", id, fmt.Sprintf("protected=%t", protected))
	message := "Backup enqueued — watch the runs list."
	if protected {
		message = "Backup enqueued with retention protection — watch the runs list."
	}
	u.flash(w, r, fmt.Sprintf("/ui/devices/%d", id), message)
}

func (u *ui) deviceDoHChain(w http.ResponseWriter, r *http.Request) {
	if !u.needAdmin(w, r) || !u.needEngine(w, r) {
		return
	}
	id, err := pathID(r)
	if err != nil {
		u.fail(w, r, 400, "Invalid device ID.")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	report, err := u.Engine.CheckDoHChain(r.Context(), id)
	if err != nil {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("HX-Retarget", "#doh-result")
		w.WriteHeader(http.StatusBadGateway)
		u.renderPageBlock(w, "device", "doh-error", u.newPage(r, "DoH", err.Error()))
		return
	}
	u.renderPageBlock(w, "device", "doh-chain", u.newPage(r, "DoH", report))
}

// Parse before CSRF FormValue can discard decoding errors. Only this route
// needs the small settings limit, independent of upload and recovery forms.
func dnsProbeForm(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, 8192)
		if r.URL.RawQuery != "" || r.ParseForm() != nil {
			http.Error(w, "Invalid DNS settings request.", 400)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (u *ui) deviceDNSProbes(w http.ResponseWriter, r *http.Request) {
	if !u.needAdmin(w, r) {
		return
	}
	id, err := pathID(r)
	if err != nil || len(r.PostForm["domains"]) != 1 || len(r.PostForm["device_instance"]) != 1 {
		u.fail(w, r, 400, "Invalid DNS settings request.")
		return
	}
	dev, err := u.Store.GetDevice(r.Context(), id)
	if err != nil {
		u.fail(w, r, 404, "Device not found.")
		return
	}
	if dev.InstanceID != r.PostForm.Get("device_instance") {
		u.fail(w, r, 409, "Device changed. Reload before saving.")
		return
	}
	names, err := jobs.ParseDNSProbes(r.PostForm.Get("domains"))
	if err != nil {
		u.fail(w, r, 400, err.Error())
		return
	}
	if err := u.Store.SaveDNSProbes(r.Context(), id, dev.InstanceID, session(r).Actor, names); err != nil {
		u.fail(w, r, 500, "Cannot save DNS test settings. Reload and try again.")
		return
	}
	u.flashRedirect(w, r, fmt.Sprintf("/ui/devices/%d?tab=dns&dns-settings=open", id), "DNS test settings saved in Gonetik. Run Check DNS to see the results.")
}

func (u *ui) deviceDoHCheck(w http.ResponseWriter, r *http.Request) {
	if !u.needAdmin(w, r) || !u.needEngine(w, r) {
		return
	}
	id, err := pathID(r)
	if err != nil {
		u.fail(w, r, http.StatusBadRequest, "Invalid device ID.")
		return
	}
	dev, err := u.Store.GetDevice(r.Context(), id)
	if err != nil {
		u.fail(w, r, http.StatusNotFound, "Device not found.")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	if err := r.ParseForm(); err != nil {
		u.fail(w, r, 400, "Invalid DNS request.")
		return
	}
	if len(r.PostForm["flush"]) > 0 || len(r.PostForm["intent"]) > 0 {
		u.deviceDNSFlush(w, r, dev)
		return
	}
	report, err := u.Engine.CheckDeviceDNS(r.Context(), dev)
	u.renderDNSResult(w, r, report, err)
}

func (u *ui) renderDNSResult(w http.ResponseWriter, r *http.Request, report jobs.DoHReport, err error) {
	w.Header().Set("HX-Retarget", "#doh-result")
	if err != nil {
		// Replace a previous successful check rather than leave stale results visible.
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusBadGateway)
		u.renderPageBlock(w, "device", "doh-error", u.newPage(r, "DoH", err.Error()))
		return
	}
	u.renderPageBlock(w, "device", "doh-report", u.newPage(r, "DoH", report))
}

func (u *ui) deviceCheck(w http.ResponseWriter, r *http.Request) {
	if !u.needEngine(w, r) || !u.needAdmin(w, r) {
		return
	}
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
	if _, err := u.Engine.RefreshFacts(r.Context(), dev); err != nil {
		u.fail(w, r, http.StatusBadGateway, err.Error())
		return
	}
	u.flashRedirect(w, r, fmt.Sprintf("/ui/devices/%d", id), "Facts refreshed.")
}

func (u *ui) deviceTrustHostKey(w http.ResponseWriter, r *http.Request) {
	if !u.needAdmin(w, r) {
		return
	}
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
	c, err := u.Store.SSHIdentityChange(r.Context(), id)
	if err != nil {
		u.fail(w, r, http.StatusInternalServerError, "cannot read SSH identity evidence")
		return
	}
	if c == nil {
		u.fail(w, r, http.StatusConflict, "No current SSH identity change. Refresh the device page.")
		return
	}
	if r.FormValue("intent") == "" && r.FormValue("candidate") != c.Token {
		u.fail(w, r, http.StatusConflict, sqlite.ErrSSHIdentityChanged.Error())
		return
	}
	if r.FormValue("intent") == "" {
		current, parseErr := url.Parse(r.Header.Get("HX-Current-URL"))
		if parseErr == nil && current.Host == r.Host && current.Path == fmt.Sprintf("/ui/devices/%d", id) {
			r.PostForm.Set("tab", current.Query().Get("tab"))
		}
	}
	vals, ok := u.confirmed(w, r, "device-trust-hostkey",
		fmt.Sprintf("Trust replacement SSH key %s for %q (%s:%d)?", c.NewFingerprint, dev.Name, c.Address, c.Port),
		fmt.Sprintf("Replaces trusted key %s. Confirm only after independently verifying the replacement fingerprint through a trusted router console or WinBox session. This changes trust only; it does not retry jobs, install updates or reboot the router.", c.OldFingerprint))
	if !ok {
		return
	}
	if err := u.Store.TrustSSHIdentity(r.Context(), id, vals.Get("candidate"), session(r).Actor); err != nil {
		u.fail(w, r, http.StatusConflict, "SSH trust was not changed. Refresh the page and verify the current fingerprint again.")
		return
	}
	path := fmt.Sprintf("/ui/devices/%d", id)
	if tab := vals.Get("tab"); tab == "update" || tab == "binary" || tab == "dns" || (tab == "certificates" && hasCapability("configuration.changes")) {
		path += "?tab=" + tab
	}
	u.flashRedirect(w, r, path, "Replacement SSH key trusted. Run Refresh device facts to verify connectivity; failed operations have not been retried.")
}

func (u *ui) deviceRemove(w http.ResponseWriter, r *http.Request) {
	if !u.needEngine(w, r) || !u.needAdmin(w, r) {
		return
	}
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
	snaps, backups, _, _ := u.Store.DeviceUsage(r.Context(), id)
	// Retyping the name, not just a second click: removal deletes every
	// snapshot and backup gonetik holds for the device, and the Remove button
	// sits on the device page next to buttons people press all day.
	if _, ok := u.confirmedTyping(w, r, "device-remove",
		fmt.Sprintf("Remove device %q and all its recorded history?", dev.Name),
		fmt.Sprintf("Irreversibly deletes %d snapshot(s) and %d binary backup(s).", snaps, backups),
		dev.Name); !ok {
		return
	}
	if err := u.Engine.RemoveDevice(r.Context(), dev, false); err != nil {
		u.fail(w, r, http.StatusBadRequest, err.Error())
		return
	}
	u.audit(r, "device.remove", id, dev.Name)
	u.flashRedirect(w, r, "/ui/devices", fmt.Sprintf("Device %q removed.", dev.Name))
}

func (u *ui) deviceRestore(w http.ResponseWriter, r *http.Request) {
	if !u.needEngine(w, r) || !u.needAdmin(w, r) {
		return
	}
	id, err := pathID(r)
	if err != nil {
		u.fail(w, r, http.StatusBadRequest, "invalid id")
		return
	}
	// The confirm dialog posts only csrf+intent, so backup_id is absent from
	// the confirmed request. The form value here feeds the dialog's summary on
	// the first POST; the value that executes comes from confirmed()'s staged
	// copy, which is bound to this action's kind.
	backupID, _ := strconv.ParseInt(r.FormValue("backup_id"), 10, 64)
	dev, _ := u.Store.GetDevice(r.Context(), id)
	vals, ok := u.confirmed(w, r, "device-restore",
		fmt.Sprintf("Restore binary backup %d onto %q?", backupID, dev.Name),
		"The device REBOOTS. A pre-restore safety backup is taken first.")
	if !ok {
		return
	}
	backupID, _ = strconv.ParseInt(vals.Get("backup_id"), 10, 64)
	if backupID == 0 {
		u.fail(w, r, http.StatusBadRequest, "choose a backup")
		return
	}
	bid := backupID
	u.RunDetached(fmt.Sprintf("restore-%d", bid), func(ctx context.Context) {
		if _, err := u.Engine.Restore(ctx, bid); err != nil {
			u.Logger.Warn("restore failed", "backup", bid, "error", err)
		}
	})
	u.audit(r, "device.restore", id, fmt.Sprintf("backup %d", bid))
	u.flashRedirect(w, r, fmt.Sprintf("/ui/devices/%d", id), "Restore started — the device will reboot and return.")
}

// splitCSV splits a comma/space-separated tag string.
func splitCSV(s string) []string {
	f := strings.FieldsFunc(s, func(c rune) bool { return c == ',' || c == ' ' })
	return f
}

// qrDataURI renders text as a PNG data URI for inline display (WireGuard
// configs at enrollment, TOTP otpauth URLs).
//
// The template.URL type is required, not cosmetic: html/template's URL
// filter allows only http/https/mailto in a src attribute and rewrites
// anything else — a data: URI included — to "#ZgotmplZ". The value is safe
// to mark: it is a base64 encoding of bytes this process just produced.
func qrDataURI(text string) template.URL {
	png, err := qrcode.Encode(text, qrcode.Medium, 320)
	if err != nil {
		return ""
	}
	return template.URL("data:image/png;base64," + b64(png))
}

func deviceGroupSelection(r *http.Request) ([]int64, error) {
	if err := r.ParseForm(); err != nil {
		return nil, fmt.Errorf("invalid form")
	}
	var groups []int64
	for _, raw := range r.PostForm["groups"] {
		id, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || id <= 0 {
			return nil, fmt.Errorf("invalid group selection")
		}
		groups = append(groups, id)
	}
	return groups, nil
}

func (u *ui) deviceGroups(w http.ResponseWriter, r *http.Request) {
	if !u.needAdmin(w, r) {
		return
	}
	id, err := pathID(r)
	if err != nil {
		u.fail(w, r, http.StatusBadRequest, "invalid device id")
		return
	}
	groups, err := deviceGroupSelection(r)
	if err != nil {
		u.fail(w, r, http.StatusBadRequest, err.Error())
		return
	}
	if err := u.Store.SetDeviceGroups(r.Context(), id, groups); err != nil {
		u.fail(w, r, http.StatusBadRequest, err.Error())
		return
	}
	u.audit(r, "device.groups", id, fmt.Sprint(groups))
	u.flashRedirect(w, r, fmt.Sprintf("/ui/devices/%d", id), "Groups saved.")
}
