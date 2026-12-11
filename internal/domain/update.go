package domain

import "time"

// CampaignState is the lifecycle of an update campaign.
type CampaignState string

const (
	CampaignDraft          CampaignState = "draft"
	CampaignCanary         CampaignState = "canary"      // canary wave upgrading
	CampaignSoak           CampaignState = "canary_soak" // canary done, soaking before waves
	CampaignRolling        CampaignState = "rolling"     // rolling through waves
	CampaignPaused         CampaignState = "paused"      // frozen by a failure; needs a human
	CampaignAwaitingReboot CampaignState = "awaiting_reboot"
	CampaignDone           CampaignState = "done"
	CampaignAborted        CampaignState = "aborted"
)

// CampaignDeviceState is one device's progress within a campaign.
type CampaignDeviceState string

const (
	CDPending        CampaignDeviceState = "pending"
	CDPreBackup      CampaignDeviceState = "prebackup"
	CDInstalling     CampaignDeviceState = "installing"
	CDVerifying      CampaignDeviceState = "verifying"
	CDFirmware       CampaignDeviceState = "firmware" // RouterBOOT upgrade + activation reboot
	CDAwaitingReboot CampaignDeviceState = "awaiting_reboot"
	CDOK             CampaignDeviceState = "ok"
	CDFailed         CampaignDeviceState = "failed"
	CDSkipped        CampaignDeviceState = "skipped"
)

// UpdateCampaign is a staged fleet upgrade.
type UpdateCampaign struct {
	ID            int64
	Name          string
	TargetVersion string
	Channel       string
	State         CampaignState
	CanaryGroupID int64
	SoakMinutes   int
	BatchSize     int
	// UpgradeFirmware also upgrades RouterBOOT after a successful OS update,
	// with a second reboot to activate and verify it.
	UpgradeFirmware        bool
	CheckConfigAfterUpdate bool
	ManualFirmwareReboot   bool // confirmation selected administrator activation
	// FirmwareTarget selects a firmware-only campaign and pins its boot firmware.
	// TargetVersion pins the RouterOS version that must remain installed.
	FirmwareTarget string
	// TransitionFromChannel and TransitionFromVersion bind an explicit channel
	// transition to the state the operator confirmed. Both are empty for an
	// ordinary update; neither is a generic downgrade override.
	TransitionFromChannel string
	TransitionFromVersion string
	CreatedAt             time.Time
	ApprovedBy            string
}

// CampaignDevice is one device's slot in a campaign.
type CampaignDevice struct {
	ConfigRefreshState string
	ConfigRefreshError string
	FirmwareTarget     string // durable write intent; resume only verifies it
	FirmwareStaged     bool   // positive staging acknowledgement, not activation
	FirmwareVersion    string
	LastStage          string
	CampaignID         int64
	DeviceID           int64
	Wave               int // 0 = canary
	State              CampaignDeviceState
	FromVersion        string
	ToVersion          string
	Error              string
}
