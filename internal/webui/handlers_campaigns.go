package webui

import (
	"context"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
)

const campaignsPageSize = 50

type campaignsData struct {
	Campaigns    []domain.UpdateCampaign
	Groups       []sqliteGroup
	TargetGroups []sqlite.DeviceGroup
	Devices      []domain.Device
	// Channels the create form offers. The same list the handler validates
	// against, so the picker cannot offer a chain the POST then refuses.
	Channels []string
	Pager    pager
}

// sqliteGroup mirrors the store's group row without importing its name here.
type sqliteGroup struct {
	Name     string
	IsCanary bool
}

func (u *ui) campaigns(w http.ResponseWriter, r *http.Request) {
	limit, offset, pageN := pageWindow(r, campaignsPageSize)
	camps, total, err := u.Store.ListCampaignsPage(r.Context(), limit, offset)
	if err != nil {
		u.fail(w, r, http.StatusInternalServerError, "storage error")
		return
	}
	data := campaignsData{Campaigns: camps, Channels: updateChannels, Pager: newPager(r, pageN, campaignsPageSize, total)}
	if groups, err := u.Store.ListGroups(r.Context()); err == nil {
		data.TargetGroups = groups
		for _, g := range groups {
			if g.Automatic() {
				continue
			}
			data.Groups = append(data.Groups, sqliteGroup{Name: g.Name, IsCanary: g.IsCanary})
		}
	}
	data.Devices, _ = u.Store.ListDevices(r.Context())
	u.render(w, r, "campaigns", u.newPage(r, "Campaigns", data))
}

type campaignDetail struct {
	Total                       int
	Pager                       pager
	Campaign                    domain.UpdateCampaign
	Devices                     []campaignDeviceRow
	Summary                     string
	CanRun, CanResume, CanAbort bool
}

type campaignDeviceRow struct {
	ConfigRefreshError string
	FirmwareTarget     string
	FirmwareStaged     bool
	ID                 int64
	FirmwareVersion    string
	Steps              []campaignStep
	Name               string
	Wave               int
	State              string
	Version            string
	Error              string
}

func (u *ui) campaignPage(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r)
	if err != nil {
		u.fail(w, r, http.StatusBadRequest, "invalid id")
		return
	}
	camp, err := u.Store.GetCampaign(r.Context(), id)
	if err != nil {
		u.fail(w, r, http.StatusNotFound, "campaign not found")
		return
	}
	data, err := u.campaignDetailData(r, camp)
	if err != nil {
		u.fail(w, r, http.StatusInternalServerError, "Could not read update progress.")
		return
	}
	u.render(w, r, "campaign", u.newPage(r, camp.Name, data))
}

func (u *ui) campaignDevicesFragment(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r)
	if err != nil {
		u.fail(w, r, http.StatusBadRequest, "invalid id")
		return
	}
	camp, err := u.Store.GetCampaign(r.Context(), id)
	if err != nil {
		u.fail(w, r, http.StatusNotFound, "campaign not found")
		return
	}
	data, err := u.campaignDetailData(r, camp)
	if err != nil {
		u.fail(w, r, http.StatusInternalServerError, "Could not read update progress.")
		return
	}
	u.renderPageBlock(w, "campaign", "campaign-devices", u.newPage(r, camp.Name, data))
}

func (u *ui) campaignDetailData(r *http.Request, camp domain.UpdateCampaign) (campaignDetail, error) {
	limit, offset, pageN := pageWindow(r, 25)
	camp, rows, total, activeActivation, err := u.Store.CampaignProgressPage(r.Context(), camp.ID, limit, offset)
	if err != nil {
		return campaignDetail{}, err
	}
	cd := campaignDetail{Campaign: camp}
	cd.CanRun = camp.State == domain.CampaignDraft
	cd.CanResume = camp.State == domain.CampaignPaused || camp.State == domain.CampaignAwaitingReboot
	cd.CanAbort = camp.State != domain.CampaignDone && camp.State != domain.CampaignAborted
	cd.Summary = campaignSummary(camp.State)
	if activeActivation {
		cd.CanResume = false
		if camp.State == domain.CampaignAwaitingReboot {
			cd.Campaign.State = domain.CampaignRolling
			cd.Summary = "Firmware activation or verification is in progress. Wait for the result; do not reboot the router manually while Gonetik is working."
		}
	}
	cd.Total = total
	cd.Pager = newPagerAt(fmt.Sprintf("/ui/campaigns/%d", camp.ID), r.URL.Query(), pageN, 25, total)
	for _, d := range rows {
		if activeActivation && d.State == domain.CDAwaitingReboot {
			d.State = domain.CDFirmware
		}
		dev, err := u.Store.GetDevice(r.Context(), d.DeviceID)
		if err != nil {
			return cd, err
		}
		cd.Devices = append(cd.Devices, campaignDeviceRow{
			ConfigRefreshError: d.ConfigRefreshError,
			FirmwareTarget:     d.FirmwareTarget, FirmwareStaged: d.FirmwareStaged,
			ID: d.DeviceID, FirmwareVersion: d.FirmwareVersion, Steps: campaignSteps(camp, d),
			Name: dev.Name, Wave: d.Wave, State: string(d.State), Version: d.ToVersion, Error: d.Error,
		})
		if d.State == domain.CDPending {
			cd.Devices[len(cd.Devices)-1].Version = ""
		}
	}
	return cd, nil
}

func (u *ui) campaignCreate(w http.ResponseWriter, r *http.Request) {
	if !u.needEngine(w, r) || !u.needAdmin(w, r) {
		return
	}
	name := r.FormValue("name")
	target := r.FormValue("target_version")
	if name == "" || target == "" {
		u.fail(w, r, http.StatusBadRequest, "name and target version are required")
		return
	}
	soak, _ := strconv.Atoi(r.FormValue("soak_minutes"))
	batch, _ := strconv.Atoi(r.FormValue("batch_size"))
	var canaryID int64
	if g := r.FormValue("canary_group"); g != "" {
		id, err := u.Store.GroupByName(r.Context(), g)
		if err != nil || id == 0 {
			u.fail(w, r, http.StatusBadRequest, "canary group not found")
			return
		}
		canaryID = id
	}
	groups, err := u.targetGroupSelection(r)
	if err != nil {
		u.fail(w, r, http.StatusBadRequest, err.Error())
		return
	}
	sel := domain.TargetSelector{Tags: splitCSV(r.FormValue("tags")), Groups: groups}
	for _, dn := range splitCSV(r.FormValue("devices")) {
		dev, err := u.Store.DeviceByName(r.Context(), dn)
		if err != nil {
			u.fail(w, r, http.StatusBadRequest, "device "+dn+" not found")
			return
		}
		sel.Devices = append(sel.Devices, dev.ID)
	}
	// A campaign's chain is written to every device in it, so a free-text form
	// field does not go straight into the plan.
	campaignChannel := r.FormValue("channel")
	if !acceptableChain(campaignChannel) {
		u.fail(w, r, http.StatusBadRequest,
			"this page will not switch devices to the "+campaignChannel+" chain: want "+strings.Join(updateChannels, ", "))
		return
	}
	campID, err := u.Engine.PlanCampaign(r.Context(), domain.UpdateCampaign{
		Name: name, TargetVersion: target, Channel: campaignChannel,
		CanaryGroupID: canaryID, SoakMinutes: soak, BatchSize: batch,
		UpgradeFirmware:        r.FormValue("upgrade_firmware") != "",
		CheckConfigAfterUpdate: r.FormValue("check_config_after_update") == "1",
	}, sel)
	if err != nil {
		u.fail(w, r, http.StatusBadRequest, err.Error())
		return
	}
	u.audit(r, "campaign.create", 0, name)
	redirectSeeOther(w, r, fmt.Sprintf("/ui/campaigns/%d", campID))
}

func (u *ui) campaignRun(w http.ResponseWriter, r *http.Request) {
	if !u.needEngine(w, r) || !u.needAdmin(w, r) {
		return
	}
	id, err := pathID(r)
	if err != nil {
		u.fail(w, r, http.StatusBadRequest, "invalid id")
		return
	}
	camp, err := u.Store.GetCampaign(r.Context(), id)
	if err != nil {
		u.fail(w, r, http.StatusNotFound, "campaign not found")
		return
	}
	summary := fmt.Sprintf("Run campaign %q (upgrade to %s)%s?", camp.Name, camp.TargetVersion, chainNote("every device in it", camp.Channel))
	if camp.FirmwareTarget != "" {
		summary = fmt.Sprintf("Run RouterBOARD firmware update %q to %s?", camp.Name, camp.FirmwareTarget)
	}
	warning := "Devices REBOOT wave by wave; any failure freezes the campaign."
	if camp.UpgradeFirmware {
		warning += " Firmware activation checks the service account reboot policy. If permission is absent or unknown, Gonetik stages firmware and waits for an administrator to reboot manually, then verifies it before continuing."
	}
	if camp.CheckConfigAfterUpdate {
		warning += " Collect a plain configuration backup and run Config checks after each verified update. This separate result never repeats firmware installation."
	}
	if _, ok := u.confirmed(w, r, "campaign-run", summary, warning); !ok {
		return
	}
	if camp.State != domain.CampaignDraft {
		u.fail(w, r, http.StatusConflict, "This update has already started. Refresh its progress before choosing an action.")
		return
	}
	u.RunDetached(fmt.Sprintf("campaign-run-%d", id), func(ctx context.Context) {
		if err := u.Engine.RunCampaign(ctx, id); err != nil {
			u.Logger.Warn("campaign run ended", "campaign", id, "error", err)
		}
	})
	u.audit(r, "campaign.run", 0, camp.Name)
	u.flashRedirect(w, r, fmt.Sprintf("/ui/campaigns/%d", id), "Update requested. Progress and the result appear below.")
}

func (u *ui) campaignResume(w http.ResponseWriter, r *http.Request) {
	if !u.needEngine(w, r) || !u.needAdmin(w, r) {
		return
	}
	id, err := pathID(r)
	if err != nil {
		u.fail(w, r, http.StatusBadRequest, "invalid id")
		return
	}
	camp, err := u.Store.GetCampaign(r.Context(), id)
	if err != nil {
		u.fail(w, r, http.StatusNotFound, "campaign not found")
		return
	}
	warning := "Retries failed devices and continues the rollout; devices REBOOT."
	summary := fmt.Sprintf("Resume frozen campaign %q%s?", camp.Name, chainNote("every device in it", camp.Channel))
	if camp.State == domain.CampaignAwaitingReboot {
		warning = "Reads the running RouterOS and RouterBOARD versions for staged devices without repeating their firmware write or reboot. If activation is verified, remaining devices in the campaign continue and may reboot."
		summary = fmt.Sprintf("Verify the administrator reboot and continue %q?", camp.Name)
	}
	if _, ok := u.confirmed(w, r, "campaign-resume",
		summary,
		warning); !ok {
		return
	}
	if camp.State != domain.CampaignPaused && camp.State != domain.CampaignAwaitingReboot {
		u.fail(w, r, http.StatusConflict, "Only a paused update or one awaiting manual reboot can be resumed. Refresh its progress.")
		return
	}
	u.RunDetached(fmt.Sprintf("campaign-resume-%d", id), func(ctx context.Context) {
		if err := u.Engine.ResumeCampaign(ctx, id); err != nil {
			u.Logger.Warn("campaign resume ended", "campaign", id, "error", err)
		}
	})
	u.audit(r, "campaign.resume", 0, camp.Name)
	u.flashRedirect(w, r, fmt.Sprintf("/ui/campaigns/%d", id), "Campaign resuming.")
}

func (u *ui) campaignAbort(w http.ResponseWriter, r *http.Request) {
	if !u.needEngine(w, r) || !u.needAdmin(w, r) {
		return
	}
	id, err := pathID(r)
	if err != nil {
		u.fail(w, r, http.StatusBadRequest, "invalid id")
		return
	}
	camp, err := u.Store.GetCampaign(r.Context(), id)
	if err != nil {
		u.fail(w, r, http.StatusNotFound, "campaign not found")
		return
	}
	if _, ok := u.confirmed(w, r, "campaign-abort",
		fmt.Sprintf("Abort campaign %q?", camp.Name),
		"Devices mid-update finish their current step; the rest are skipped."); !ok {
		return
	}
	if err := u.Engine.AbortCampaign(r.Context(), id); err != nil {
		u.fail(w, r, http.StatusBadRequest, err.Error())
		return
	}
	u.audit(r, "campaign.abort", 0, camp.Name)
	u.flashRedirect(w, r, fmt.Sprintf("/ui/campaigns/%d", id), "Campaign aborted.")
}

var _ = context.Background
