package jobs

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/driver"
	"github.com/BlackVS/gonetik/internal/rosver"
)

var ErrAwaitingReboot = errors.New("awaiting administrator reboot")

// RebootPermission is a read-only preflight. Unknown permissions select manual
// activation; absence of explicit reboot never prevents the OS self-reboot.
func (e *Engine) RebootPermission(ctx context.Context, dev domain.Device) (bool, error) {
	if e.Dialer == nil {
		return false, fmt.Errorf("permission check unavailable")
	}
	sess, err := e.Dialer.Dial(ctx, dev)
	if err != nil {
		return false, err
	}
	defer sess.Close()
	reader, ok := sess.(driver.RebootPermissionReader)
	if !ok {
		return false, fmt.Errorf("driver cannot read reboot permission")
	}
	return reader.RebootPermitted(ctx)
}

// activateFirmware reads the intended boot version before staging it and checks
// both OS and boot firmware after activation. The caller holds the device claim.
func (e *Engine) activateFirmware(ctx context.Context, campaignID int64, dev domain.Device, osVersion, target string, manual bool) (driver.Facts, string, error) {
	sess, err := e.Dialer.Dial(ctx, dev)
	if err != nil {
		return driver.Facts{}, "", err
	}
	defer sess.Close()
	reader, ok := sess.(driver.FirmwareReader)
	if !ok {
		return driver.Facts{}, "", fmt.Errorf("driver cannot verify RouterBOARD firmware")
	}
	status, err := reader.FirmwareStatus(ctx)
	if err != nil {
		return driver.Facts{}, "", err
	}
	if !status.Supported {
		if target != "" {
			return driver.Facts{}, "", fmt.Errorf("device has no RouterBOARD firmware")
		}
		facts, err := sess.Facts(ctx)
		return facts, status.Current, err
	}
	if status.Current == "" || status.Available == "" {
		return driver.Facts{}, "", fmt.Errorf("RouterBOARD firmware versions are missing")
	}
	if target == "" {
		target = status.Available
	}
	if !sameBuild(status.Available, target) {
		return driver.Facts{}, "", fmt.Errorf("available RouterBOARD firmware is %s, expected %s; check again before updating", status.Available, target)
	}
	if sameBuild(status.Current, target) {
		facts, err := sess.Facts(ctx)
		return facts, status.Current, err
	}
	currentVersion, currentErr := rosver.Parse(status.Current)
	targetVersion, targetErr := rosver.Parse(target)
	if currentErr != nil || targetErr != nil || !rosver.Less(currentVersion, targetVersion) {
		return driver.Facts{}, "", fmt.Errorf("RouterBOARD firmware %s is not a verified upgrade from %s", target, status.Current)
	}
	permitted := false
	if permissions, ok := sess.(driver.RebootPermissionReader); ok {
		permitted, err = permissions.RebootPermitted(ctx)
		if err != nil {
			permitted = false
		}
	}
	up, ok := sess.(driver.Updater)
	if !ok {
		return driver.Facts{}, "", fmt.Errorf("driver cannot stage firmware")
	}
	if err := checkCampaignClaim(ctx); err != nil {
		return driver.Facts{}, "", err
	}
	if err := e.Store.BeginCampaignFirmware(ctx, campaignID, dev.ID, osVersion, target); err != nil {
		return driver.Facts{}, "", err
	}
	if err := up.UpgradeFirmware(ctx); err != nil {
		return driver.Facts{}, "", fmt.Errorf("firmware staging outcome requires inspection; resume will verify only: %w", err)
	}
	if err := e.Store.AcknowledgeCampaignFirmware(context.WithoutCancel(ctx), campaignID, dev.ID); err != nil {
		return driver.Facts{}, "", err
	}
	if manual || !permitted {
		return driver.Facts{}, "", ErrAwaitingReboot
	}
	rb, ok := sess.(driver.Rebooter)
	if !ok {
		return driver.Facts{}, "", ErrAwaitingReboot
	}
	if err := rb.Reboot(ctx); err != nil {
		return driver.Facts{}, "", fmt.Errorf("%w: automatic reboot was not confirmed", ErrAwaitingReboot)
	}
	e.setDeviceStatus(context.WithoutCancel(ctx), dev.ID, domain.StatusUnreachable)
	facts, err := e.waitForReturn(ctx, dev, 6*time.Minute)
	if err != nil {
		return facts, "", fmt.Errorf("firmware reboot: %w", err)
	}
	if facts.OSVersion == "" || !sameBuild(facts.OSVersion, osVersion) {
		return facts, "", fmt.Errorf("firmware reboot returned RouterOS %q, expected %s", facts.OSVersion, osVersion)
	}
	returned, err := e.Dialer.Dial(ctx, dev)
	if err != nil {
		return facts, "", err
	}
	defer returned.Close()
	reader, ok = returned.(driver.FirmwareReader)
	if !ok {
		return facts, "", fmt.Errorf("driver cannot verify RouterBOARD firmware after reboot")
	}
	status, err = reader.FirmwareStatus(ctx)
	if err != nil {
		return facts, "", err
	}
	if !status.Supported || status.Current == "" || !sameBuild(status.Current, target) {
		return facts, "", fmt.Errorf("RouterBOARD firmware verification failed: running %q, expected %s", status.Current, target)
	}
	return facts, status.Current, nil
}

func (e *Engine) finishCampaignFirmware(ctx context.Context, camp domain.UpdateCampaign, dev domain.Device, osVersion string) error {
	target, recordedOS, _, err := e.Store.CampaignFirmwareIntent(ctx, camp.ID, dev.ID)
	if err != nil {
		return err
	}
	var facts driver.Facts
	var firmware string
	e.setCampaignDevice(context.WithoutCancel(ctx), camp.ID, dev.ID, domain.CDFirmware, osVersion, "")
	if target != "" {
		osVersion = recordedOS
		facts, firmware, err = e.verifyStagedFirmware(ctx, dev, recordedOS, target)
	} else {
		facts, firmware, err = e.activateFirmware(ctx, camp.ID, dev, osVersion, camp.FirmwareTarget, camp.ManualFirmwareReboot)
	}
	if errors.Is(err, ErrAwaitingReboot) {
		if saveErr := e.Store.SetCampaignDevice(context.WithoutCancel(ctx), camp.ID, dev.ID, domain.CDAwaitingReboot, osVersion, ""); saveErr != nil {
			return saveErr
		}
		return err
	}
	if err != nil {
		e.setCampaignDevice(context.WithoutCancel(ctx), camp.ID, dev.ID, domain.CDFailed, osVersion, "firmware: "+err.Error())
		return err
	}
	if facts.OSVersion == "" || !sameBuild(facts.OSVersion, osVersion) {
		err := fmt.Errorf("RouterOS version changed during firmware update: got %q, expected %s", facts.OSVersion, osVersion)
		e.setCampaignDevice(context.WithoutCancel(ctx), camp.ID, dev.ID, domain.CDFailed, facts.OSVersion, err.Error())
		return err
	}
	if err := e.Store.RecordCampaignFirmware(context.WithoutCancel(ctx), camp.ID, dev.ID, firmware); err != nil {
		e.setCampaignDevice(context.WithoutCancel(ctx), camp.ID, dev.ID, domain.CDFailed, osVersion, "could not record firmware verification")
		return err
	}
	_ = e.updateFacts(context.WithoutCancel(ctx), dev.ID, facts)
	e.setCampaignDevice(context.WithoutCancel(ctx), camp.ID, dev.ID, domain.CDOK, facts.OSVersion, "")
	return nil
}

func (e *Engine) verifyStagedFirmware(ctx context.Context, dev domain.Device, osVersion, target string) (driver.Facts, string, error) {
	sess, err := e.Dialer.Dial(ctx, dev)
	if err != nil {
		return driver.Facts{}, "", fmt.Errorf("%w: router is not reachable yet", ErrAwaitingReboot)
	}
	defer sess.Close()
	facts, err := sess.Facts(ctx)
	if err != nil {
		return facts, "", err
	}
	if !sameBuild(facts.OSVersion, osVersion) {
		return facts, "", fmt.Errorf("RouterOS changed: running %q, expected %s", facts.OSVersion, osVersion)
	}
	reader, ok := sess.(driver.FirmwareReader)
	if !ok {
		return facts, "", fmt.Errorf("driver cannot verify firmware")
	}
	status, err := reader.FirmwareStatus(ctx)
	if err != nil {
		return facts, "", err
	}
	if !status.Supported {
		return facts, "", fmt.Errorf("RouterBOARD firmware is no longer available")
	}
	if !sameBuild(status.Current, target) {
		return facts, "", ErrAwaitingReboot
	}
	return facts, status.Current, nil
}
