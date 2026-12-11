package jobs

import (
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/driver"
	"github.com/BlackVS/gonetik/internal/rosver"
)

func validateChannelTransition(c domain.UpdateCampaign) error {
	if c.TransitionFromChannel == "" && c.TransitionFromVersion == "" {
		return nil
	}
	if !slices.Contains(domain.PickableChains(), c.TransitionFromChannel) || !slices.Contains(domain.PickableChains(), c.Channel) || c.Channel == c.TransitionFromChannel {
		return fmt.Errorf("channel transition requires two different supported channels; same-channel downgrade is forbidden")
	}
	from, e1 := rosver.Parse(c.TransitionFromVersion)
	to, e2 := rosver.Parse(c.TargetVersion)
	if e1 != nil || e2 != nil || from.Major != to.Major {
		return fmt.Errorf("channel transition requires valid source and target versions within the same RouterOS major version")
	}
	if c.UpgradeFirmware || c.FirmwareTarget != "" || c.CanaryGroupID != 0 || c.SoakMinutes != 0 {
		return fmt.Errorf("channel transitions do not include RouterBOARD changes or fleet rollout")
	}
	return nil
}

// ReadDeviceUpdateState is a claimed, read-only source for confirmation. It does
// not change channels or use the vendor's update-check operation.
func (e *Engine) ReadDeviceUpdateState(ctx context.Context, dev domain.Device) (driver.UpdateInfo, error) {
	ctx, release, err := e.claimDeviceForOp(ctx, dev.ID)
	if err != nil {
		return driver.UpdateInfo{}, err
	}
	defer release()
	s, err := e.Dialer.Dial(ctx, dev)
	if err != nil {
		return driver.UpdateInfo{}, err
	}
	defer s.Close()
	r, ok := s.(driver.UpdateStateReader)
	if !ok {
		return driver.UpdateInfo{}, fmt.Errorf("driver cannot read update state")
	}
	return r.ReadUpdateState(ctx)
}

// transitionCampaignDevice is deliberately separate from the newer-only fleet
// update path. A changed channel alone never authorizes installation. A retry
// after a channel change fails the original-source check and needs a new intent.
func (e *Engine) transitionCampaignDevice(ctx context.Context, c domain.UpdateCampaign, cd domain.CampaignDevice) (err error) {
	set := func(state domain.CampaignDeviceState, version, message string) {
		e.setCampaignDevice(context.WithoutCancel(ctx), c.ID, cd.DeviceID, state, version, message)
	}
	defer func() {
		if err != nil {
			set(domain.CDFailed, "", err.Error())
		}
	}()
	if err = validateChannelTransition(c); err != nil {
		return err
	}
	dev, err := e.Store.GetDevice(ctx, cd.DeviceID)
	if err != nil {
		return err
	}
	// Check before creating the safety backup, and again on the session that
	// performs the channel change. Other Gonetik work is excluded by the claim.
	checkSource := func(s driver.Session) (driver.Updater, error) {
		r, ok := s.(driver.UpdateStateReader)
		if !ok {
			return nil, fmt.Errorf("driver cannot verify transition source")
		}
		st, err := r.ReadUpdateState(ctx)
		if err != nil {
			return nil, err
		}
		if st.Channel != c.TransitionFromChannel || !sameBuild(st.Installed, c.TransitionFromVersion) {
			return nil, fmt.Errorf("transition source changed: router is %s on %s; confirmed %s on %s. Check the router and create a new transition", st.Installed, st.Channel, c.TransitionFromVersion, c.TransitionFromChannel)
		}
		up, ok := s.(driver.Updater)
		if !ok {
			return nil, fmt.Errorf("driver cannot update")
		}
		return up, nil
	}
	s, err := e.Dialer.Dial(ctx, dev)
	if err != nil {
		return err
	}
	_, err = checkSource(s)
	s.Close()
	if err != nil {
		return err
	}
	set(domain.CDPreBackup, "", "")
	if _, err = e.BinaryBackup(ctx, dev, "pre_update"); err != nil {
		return fmt.Errorf("pre-transition backup: %w", err)
	}
	s, err = e.Dialer.Dial(ctx, dev)
	if err != nil {
		return err
	}
	defer s.Close()
	up, err := checkSource(s)
	if err != nil {
		return err
	}
	if err = checkCampaignClaim(ctx); err != nil {
		return err
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	set(domain.CDInstalling, "", "")
	info, err := up.CheckUpdate(ctx, c.Channel)
	if err != nil {
		return fmt.Errorf("channel selection/check failed: %w; channel may now be %s. Check the router before planning another transition", err, c.Channel)
	}
	if info.Channel != c.Channel || !sameBuild(info.Installed, c.TransitionFromVersion) || !sameBuild(info.Latest, c.TargetVersion) {
		return fmt.Errorf("channel is now %s; router reports installed %s and offered %s, not confirmed target %s. Nothing was installed; check again and confirm a new transition", info.Channel, info.Installed, info.Latest, c.TargetVersion)
	}
	if !sameBuild(c.TargetVersion, c.TransitionFromVersion) {
		if err = checkCampaignClaim(ctx); err != nil {
			return err
		}
		if err = ctx.Err(); err != nil {
			return fmt.Errorf("channel %s selected; transition interrupted before installation: %w", c.Channel, err)
		}
		set(domain.CDVerifying, "", "")
		if err = up.DownloadInstall(ctx); err != nil {
			return fmt.Errorf("channel %s selected but installation failed: %w", c.Channel, err)
		}
		s.Close()
		e.setDeviceStatus(ctx, dev.ID, domain.StatusUnreachable)
		set(domain.CDVerifying, "", "")
		facts, waitErr := e.waitForReturn(ctx, dev, 6*time.Minute)
		if waitErr != nil {
			return fmt.Errorf("transition installation could not be verified: %w", waitErr)
		}
		if !sameBuild(facts.OSVersion, c.TargetVersion) {
			return fmt.Errorf("router returned on %s, expected %s", facts.OSVersion, c.TargetVersion)
		}
		if err = e.updateFacts(context.WithoutCancel(ctx), dev.ID, facts); err != nil {
			return err
		}
	}
	// Check both properties even for an equal-version channel-only change.
	set(domain.CDVerifying, "", "")
	verify, err := e.Dialer.Dial(ctx, dev)
	if err != nil {
		return err
	}
	defer verify.Close()
	r, ok := verify.(driver.UpdateStateReader)
	if !ok {
		return fmt.Errorf("driver cannot verify final channel")
	}
	final, err := r.ReadUpdateState(ctx)
	if err != nil {
		return err
	}
	if final.Channel != c.Channel || !sameBuild(final.Installed, c.TargetVersion) {
		return fmt.Errorf("transition result differs: %s on %s", final.Installed, final.Channel)
	}
	if err = e.Store.RecordDeviceUpdateCheck(ctx, dev.ID, final.Installed, final.Installed, final.Channel, "", "", false); err != nil {
		return err
	}
	set(domain.CDOK, final.Installed, "")
	return nil
}
