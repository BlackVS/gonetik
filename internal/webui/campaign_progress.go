package webui

import (
	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/rosver"
)

type campaignStep struct {
	Name, Status string
}

func (s campaignStep) Tone() string {
	switch s.Status {
	case "Completed":
		return "ok"
	case "Failed":
		return "bad"
	case "Awaiting manual reboot", "Unconfirmed", "No verified firmware version recorded":
		return "warn"
	default:
		return "neutral"
	}
}

func campaignSummary(state domain.CampaignState) string {
	switch state {
	case domain.CampaignDraft:
		return "Prepared and waiting to start."
	case domain.CampaignCanary, domain.CampaignRolling:
		return "Update in progress. This page refreshes automatically."
	case domain.CampaignSoak:
		return "Observing the first wave before continuing with the remaining devices."
	case domain.CampaignPaused:
		return "Update paused after a failure. Review the device details, resolve the cause, then resume."
	case domain.CampaignAwaitingReboot:
		return "Awaiting administrator reboot. Inspect the device instructions below, reboot manually when ready, then select Verify reboot and continue. Refreshing this page does not contact the router."
	case domain.CampaignDone:
		return "Update run finished. Check each device's result and verified versions below."
	case domain.CampaignAborted:
		return "Update stopped. A device already being updated finishes its current operation."
	}
	return "Update state is unknown."
}

func campaignSteps(c domain.UpdateCampaign, d domain.CampaignDevice) []campaignStep {
	stages := []domain.CampaignDeviceState{domain.CDPreBackup}
	names := []string{"Create pre-update binary backup"}
	if c.FirmwareTarget == "" {
		stages = append(stages, domain.CDInstalling, domain.CDVerifying)
		names = append(names, "Check and install RouterOS", "RouterOS reboot and version verification")
	}
	if c.TransitionFromChannel != "" {
		from, e1 := rosver.Parse(c.TransitionFromVersion)
		to, e2 := rosver.Parse(c.TargetVersion)
		names[1] = "Select channel and check the confirmed offer"
		if e1 == nil && e2 == nil && rosver.Compare(from, to) == 0 {
			names[2] = "Verify channel and unchanged RouterOS version (no reboot)"
		} else {
			names[2] = "Install RouterOS, reboot and verify channel and version"
		}
	}
	if c.UpgradeFirmware {
		stages = append(stages, domain.CDFirmware)
		names = append(names, "RouterBOARD firmware upgrade, activation reboot and verification")
	}
	position := -1
	for i, stage := range stages {
		if d.State != domain.CDPending && (string(stage) == d.LastStage || stage == d.State) {
			position = i
		}
	}
	steps := make([]campaignStep, len(stages))
	for i, stage := range stages {
		status := "Waiting"
		switch {
		case d.State == domain.CDSkipped:
			status = "Skipped — see result"
		case d.State == domain.CDOK:
			status = "Completed"
		case i < position:
			status = "Completed"
		case i == position && d.State == domain.CDFailed:
			status = "Failed"
		case stage == domain.CDFirmware && d.State == domain.CDAwaitingReboot:
			status = "Awaiting manual reboot"
		case i == position:
			status = "In progress"
		case d.State == domain.CDFailed:
			status = "Unconfirmed"
		}
		if stage == domain.CDFirmware && d.State == domain.CDOK && d.FirmwareVersion == "" {
			status = "No verified firmware version recorded"
		}
		steps[i] = campaignStep{Name: names[i], Status: status}
	}
	if c.CheckConfigAfterUpdate {
		status := "Waiting"
		switch d.ConfigRefreshState {
		case "collecting":
			status = "In progress"
		case "succeeded":
			status = "Completed"
		case "failed":
			status = "Failed"
		}
		steps = append(steps, campaignStep{Name: "Collect plain configuration and run Config checks", Status: status})
	}
	return steps
}
