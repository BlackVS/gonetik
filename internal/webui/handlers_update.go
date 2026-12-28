package webui

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/driver"
	"github.com/BlackVS/gonetik/internal/jobs"
	"github.com/BlackVS/gonetik/internal/releasefeed"
	"github.com/BlackVS/gonetik/internal/rosver"
)

type updateTabData struct {
	Boardless    bool
	RefreshFacts bool
	Device       domain.Device
	Status       *jobs.UpdateStatus
	CheckError   string
	Channel      string
	Channels     []string
	CheckedAt    time.Time
	// Changelog is a user-followed link to MikroTik's per-channel changelog —
	// gonetik makes no outbound request; the browser opens it if clicked.
	Changelog string
}

func (d updateTabData) OSUpdateAvailable() bool {
	if d.CheckedAt.IsZero() || d.Status == nil || !d.Status.Available {
		return false
	}
	return rosver.Newer(d.Device.OSVersion, d.Status.Latest)
}

// Maintenance channels supported by the explicit transition workflow.
var updateChannels = domain.PickableChains()

// acceptableChain reports whether this surface may write a chain to a device.
func acceptableChain(c string) bool {
	return c == "" || slices.Contains(updateChannels, c)
}

// chainNote spells out a chain switch in a confirm dialog.
//
// A chain is written to the device and STAYS there, so "update this router"
// and "move it to long-term permanently" must not be the same sentence - and
// for a campaign the same click does it to the whole fleet, which is why the
// subject is the caller's to name.
//
// An empty chain says nothing rather than claiming a switch: a dialog that
// announces one every time is a dialog operators learn to click through.
func chainNote(subject, chain string) string {
	if chain == "" {
		return ""
	}
	return fmt.Sprintf(" and switch %s to the %s release chain", subject, chain)
}

// changelogURL returns MikroTik's public changelog page for a channel.
func changelogURL(channel string) string {
	c := channel
	if c == "" {
		c = "stable"
	}
	return "https://mikrotik.com/download/changelogs?ax=" + url.QueryEscape(c)
}

func (u *ui) deviceUpdateFragment(w http.ResponseWriter, r *http.Request) {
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
	// No default: empty means "leave the device on its own chain", and the
	// select renders that as the first option. Defaulting to stable here made
	// every "Check now" click submit channel=stable and switch the device.
	channel := r.URL.Query().Get("channel")
	data := savedUpdateTab(dev, channel)
	data.RefreshFacts = true
	u.renderPageBlock(w, "device", "update-tab", u.newPage(r, dev.Name, data))
}

// An unreadable firmware version alone says nothing about the hardware.
func boardlessDevice(dev domain.Device) bool {
	return driver.RouterOSBoardless(dev.Board, dev.Arch)
}

func savedUpdateTab(dev domain.Device, channel string) updateTabData {
	d := updateTabData{Device: dev, CheckedAt: dev.UpdateCheckedAt, Channel: channel, Channels: updateChannels, Changelog: changelogURL(channel)}
	d.Boardless = boardlessDevice(dev)
	if !dev.UpdateCheckedAt.IsZero() || dev.FirmwareCurrent != "" {
		d.Status = &jobs.UpdateStatus{Installed: dev.OSVersion, Latest: dev.LatestVersion, Available: dev.UpdateAvailable, Channel: dev.UpdateChannel, FirmwareCurrent: dev.FirmwareCurrent, FirmwareUpgrade: dev.FirmwareAvailable}
	}
	return d
}

func (u *ui) deviceUpdateCheck(w http.ResponseWriter, r *http.Request) {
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
	// Empty means "the chain the device is already on". Defaulting to stable
	// here would switch a long-term router as a side effect of a check.
	channel := r.FormValue("channel")
	if channel != "" {
		u.fail(w, r, http.StatusBadRequest, "Check now keeps the current channel. Use Preview channel transition to select another channel.")
		return
	}
	_, checkErr := u.Engine.CheckAndRecordDevice(r.Context(), dev, channel)
	// A failed package lookup can still refresh local versions. Render the
	// persisted observation in both places, including on a failed HTMX post.
	dev, err = u.Store.GetDevice(r.Context(), dev.ID)
	if err != nil {
		u.fail(w, r, http.StatusInternalServerError, "Could not load saved device versions.")
		return
	}
	data := savedUpdateTab(dev, channel)
	data.RefreshFacts = true
	if checkErr != nil {
		data.CheckError = checkErr.Error()
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("HX-Retarget", "#tab-upd")
		w.WriteHeader(http.StatusBadGateway)
	}
	u.renderPageBlock(w, "device", "update-tab", u.newPage(r, dev.Name, data))
}

func (u *ui) deviceUpdate(w http.ResponseWriter, r *http.Request) {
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
	// The confirm dialog posts only csrf+intent: these feed the dialog's
	// summary on the first POST, and the version that actually gets installed
	// comes from confirmed()'s staged copy, bound to this action's kind.
	//
	// No chain is read here: the install follows whatever chain the device is
	// already on, including one this page does not offer.
	firmware := r.FormValue("upgrade_firmware") != ""
	target := r.FormValue("target")
	firmwareTarget := r.FormValue("firmware_target")
	const unsupported = "This device has no RouterBOARD firmware. Refresh the page and update RouterOS only."
	if r.FormValue("intent") == "" && (firmware || firmwareTarget != "") && boardlessDevice(dev) {
		u.fail(w, r, http.StatusBadRequest, unsupported)
		return
	}
	fw := ""
	if firmware {
		fw = " (and RouterBOARD firmware)"
	}
	summary := fmt.Sprintf("Update %q to RouterOS %s%s now?", dev.Name, target, fw)
	warning := "Creates a binary backup, installs RouterOS and reboots. The installed version is verified when the router returns."
	if firmware {
		warning += " RouterBOARD firmware is then checked and staged if needed; activation requires another reboot."
	}
	if firmwareTarget != "" {
		summary = fmt.Sprintf("Update RouterBOARD firmware on %q to %s?", dev.Name, firmwareTarget)
		warning = "Creates a binary backup and stages the firmware. Activation requires a reboot; the running firmware and RouterOS version are verified afterward."
	}
	if r.FormValue("intent") == "" && (firmware || firmwareTarget != "") {
		checkCtx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
		allowed, permissionErr := u.Engine.RebootPermission(checkCtx, dev)
		cancel()
		// Freeze the manual choice in the one-use confirmation. Later permission
		// changes must not turn the promised manual activation into a reboot.
		if !allowed || permissionErr != nil {
			r.PostForm.Set("manual_firmware_reboot", "1")
		}
		switch {
		case permissionErr != nil:
			warning += " Reboot permission could not be verified. If firmware activation is needed, Gonetik will stage it and wait for an administrator to reboot the router manually."
		case !allowed:
			warning += " The service account has no reboot permission. RouterOS installation reboots itself; RouterBOARD activation will require one additional manual reboot by an administrator. Gonetik will wait for it and then verify the running firmware."
		default:
			warning += " Reboot permission is currently available. It is checked again before firmware staging; if unavailable then, an administrator must reboot manually."
		}
	}
	if r.FormValue("check_config_after_update") == "1" {
		warning += " After final verification, collect a plain configuration backup and run Config checks. This step has its own result; failure does not repeat the update."
	}
	vals, ok := u.confirmed(w, r, "device-update", summary, warning)
	if !ok {
		return
	}
	firmware = vals.Get("upgrade_firmware") != ""
	target = vals.Get("target")
	firmwareTarget = vals.Get("firmware_target")
	if firmwareTarget != "" {
		firmware = true
	}
	// The inventory may have changed since the operator opened the preview.
	if firmware && boardlessDevice(dev) {
		u.fail(w, r, http.StatusBadRequest, unsupported)
		return
	}
	if target == "" {
		u.fail(w, r, http.StatusBadRequest, "run a check first")
		return
	}
	campID, err := u.Engine.PlanCampaign(r.Context(), domain.UpdateCampaign{
		Name: fmt.Sprintf("update-%s-%s", dev.Name, target), TargetVersion: target,
		UpgradeFirmware: firmware, FirmwareTarget: firmwareTarget, BatchSize: 1,
		CheckConfigAfterUpdate: vals.Get("check_config_after_update") == "1",
		ManualFirmwareReboot:   vals.Get("manual_firmware_reboot") == "1",
	}, domain.TargetSelector{Devices: []int64{id}})
	if err != nil {
		u.fail(w, r, http.StatusBadRequest, err.Error())
		return
	}
	cid := campID
	u.RunDetached(fmt.Sprintf("device-update-%d", cid), func(ctx context.Context) {
		if err := u.Engine.RunCampaign(ctx, cid); err != nil {
			u.Logger.Warn("device update ended", "device", dev.Name, "campaign", cid, "error", err)
		}
	})
	u.audit(r, "device.update", id, fmt.Sprintf("campaign %d target %s", cid, target))
	u.flashRedirect(w, r, fmt.Sprintf("/ui/campaigns/%d", cid), "Update requested. Progress and the result appear below.")
}

// strip helper kept for template symmetry.
var _ = strings.TrimSpace

func (u *ui) deviceChannelTransition(w http.ResponseWriter, r *http.Request) {
	if !u.needEngine(w, r) || !u.needAdmin(w, r) {
		return
	}
	id, err := pathID(r)
	if err != nil {
		u.fail(w, r, http.StatusBadRequest, "invalid device")
		return
	}
	dev, err := u.Store.GetDevice(r.Context(), id)
	if err != nil {
		u.fail(w, r, http.StatusNotFound, "device not found")
		return
	}
	var summary, warning string
	if r.FormValue("intent") == "" {
		channel := r.FormValue("channel")
		if channel == "" || !acceptableChain(channel) {
			u.fail(w, r, http.StatusBadRequest, "Choose a supported destination channel.")
			return
		}
		source, err := u.Engine.ReadDeviceUpdateState(r.Context(), dev)
		if err != nil {
			u.fail(w, r, http.StatusBadGateway, err.Error())
			return
		}
		if source.Channel == channel {
			u.fail(w, r, http.StatusBadRequest, "Already on this channel. Use ordinary Update for a newer version; same-channel downgrade is forbidden.")
			return
		}
		lookup := u.releaseLookup
		if lookup == nil {
			lookup = func(ctx context.Context, c string) (releasefeed.Release, error) {
				return releasefeed.Latest(ctx, c, nil)
			}
		}
		release, err := lookup(r.Context(), channel)
		if err != nil {
			u.fail(w, r, http.StatusBadGateway, err.Error())
			return
		}
		from, e1 := rosver.Parse(source.Installed)
		to, e2 := rosver.Parse(release.Version)
		if e1 != nil || e2 != nil || from.Major != to.Major {
			u.fail(w, r, http.StatusBadRequest, "Cannot preview this transition: valid versions within the same RouterOS major version are required.")
			return
		}
		// Only server-observed facts enter the one-shot confirmation. Form
		// fields with these names are untrusted and are always replaced.
		for k, v := range map[string]string{"from_channel": source.Channel, "from_version": source.Installed, "target": release.Version, "channel": channel} {
			r.PostForm.Set(k, v)
			r.Form.Set(k, v)
		}
		summary = fmt.Sprintf("Move %q from %s (%s) to %s (%s)?", dev.Name, source.Installed, source.Channel, release.Version, channel)
		warning = "Creates a binary backup, changes the configured channel, checks the router's actual offer and installs only the confirmed version. Installation reboots the router. RouterBOARD firmware is not changed. If the offer differs or installation fails, the selected channel may remain configured; inspect the result before trying again."
		if rosver.Compare(to, from) < 0 {
			warning = "DOWNGRADE: the selected channel offers an older RouterOS version. Configuration compatibility may change and security fixes may be lost. " + warning
		}
		if rosver.Compare(to, from) == 0 {
			warning = "Creates a binary backup and changes only the configured channel. RouterOS is not reinstalled and the router is not rebooted. RouterBOARD firmware is not changed."
		}
		warning += fmt.Sprintf(" Vendor announcement: %s UTC; retrieved: %s UTC. The RSS announcement does not guarantee this router's update offer.", release.PublishedAt.UTC().Format("2006-01-02 15:04"), release.FetchedAt.UTC().Format("2006-01-02 15:04"))
	}
	if r.FormValue("check_config_after_update") == "1" {
		warning += " After verification, collect a plain configuration backup and run Config checks; failure does not repeat the transition."
	}
	v, ok := u.confirmed(w, r, "device-channel-transition", summary, warning)
	if !ok {
		return
	}
	cid, err := u.Engine.PlanCampaign(r.Context(), domain.UpdateCampaign{Name: fmt.Sprintf("channel-%s-%s", dev.Name, v.Get("channel")), Channel: v.Get("channel"), TargetVersion: v.Get("target"), TransitionFromChannel: v.Get("from_channel"), TransitionFromVersion: v.Get("from_version"), BatchSize: 1, CheckConfigAfterUpdate: v.Get("check_config_after_update") == "1"}, domain.TargetSelector{Devices: []int64{id}})
	if err != nil {
		u.fail(w, r, http.StatusBadRequest, err.Error())
		return
	}
	u.RunDetached(fmt.Sprintf("channel-transition-%d", cid), func(ctx context.Context) {
		if err := u.Engine.RunCampaign(ctx, cid); err != nil {
			u.Logger.Warn("channel transition ended", "device", id, "campaign", cid, "error", err)
		}
	})
	u.audit(r, "device.channel_transition", id, fmt.Sprintf("campaign %d: %s %s to %s %s", cid, v.Get("from_channel"), v.Get("from_version"), v.Get("channel"), v.Get("target")))
	u.flashRedirect(w, r, fmt.Sprintf("/ui/campaigns/%d", cid), "Channel transition requested. Progress and the result appear below.")
}
