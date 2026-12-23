package jobs

import (
	"context"
	"fmt"
	"github.com/BlackVS/gonetik/internal/advisory"
	"sort"
	"time"

	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/driver"

	"github.com/BlackVS/gonetik/internal/rosver"
)

// UpdateStatus is a device's live update availability.
type UpdateStatus struct {
	Installed string
	Latest    string
	Channel   string
	Available bool
	// Boot-firmware (RouterBOOT) versions; empty on boardless platforms.
	FirmwareCurrent string
	FirmwareUpgrade string
}

func (s UpdateStatus) FirmwareUpdateAvailable() bool {
	current, currentErr := rosver.Parse(s.FirmwareCurrent)
	available, availableErr := rosver.Parse(s.FirmwareUpgrade)
	return currentErr == nil && availableErr == nil && rosver.Less(current, available)
}

// ComplianceRow is one version group in the fleet report.
type ComplianceRow struct {
	Version string
	Count   int
	Devices []string
}

// ComplianceReport summarizes the fleet's RouterOS versions from stored
// facts. If target is non-empty, Compliant counts devices already on it.
type ComplianceReport struct {
	Total     int
	Compliant int
	Target    string
	ByVersion []ComplianceRow
}

// Compliance builds a version-distribution report from the last known facts
// of every device (no live polling — run a facts/backup job first to refresh).
func (e *Engine) Compliance(ctx context.Context, target string) (ComplianceReport, error) {
	// A target nobody can parse matches no device, so the report would say a
	// fully patched fleet is entirely non-compliant and look exactly like a
	// genuinely unpatched one. PlanCampaign refuses the same string.
	if target != "" {
		if _, err := rosver.Parse(target); err != nil {
			return ComplianceReport{}, fmt.Errorf("%w: target version %q is not a RouterOS version: %v",
				ErrBadInput, target, err)
		}
	}
	devices, err := e.Store.ListDevices(ctx)
	if err != nil {
		return ComplianceReport{}, err
	}
	rep := ComplianceReport{Total: len(devices), Target: target}
	groups := map[string][]string{}
	for _, d := range devices {
		v := d.OSVersion
		if v == "" {
			v = "unknown"
		}
		groups[v] = append(groups[v], d.Name)
		if target != "" && sameBuild(d.OSVersion, target) {
			rep.Compliant++
		}
	}
	for v, names := range groups {
		sort.Strings(names)
		rep.ByVersion = append(rep.ByVersion, ComplianceRow{Version: v, Count: len(names), Devices: names})
	}
	// Newest-looking versions first; "unknown" sinks to the bottom.
	sort.Slice(rep.ByVersion, func(i, j int) bool {
		a, b := rep.ByVersion[i].Version, rep.ByVersion[j].Version
		if (a == "unknown") != (b == "unknown") {
			return b == "unknown"
		}
		return a > b
	})
	return rep, nil
}

// CheckDevice refreshes a single device's available-update info live.
func (e *Engine) CheckDevice(ctx context.Context, dev domain.Device, channel string) (UpdateStatus, error) {
	return e.checkDevice(ctx, dev, channel, false)
}

// CheckAndRecordDevice saves the result before releasing the device claim.
func (e *Engine) CheckAndRecordDevice(ctx context.Context, dev domain.Device, channel string) (UpdateStatus, error) {
	return e.checkDevice(ctx, dev, channel, true)
}

func (e *Engine) recordUpdate(ctx context.Context, id int64, info driver.UpdateInfo) error {
	return e.Store.RecordDeviceVersions(ctx, id, domain.Device{
		OSVersion: info.Installed, LatestVersion: info.Latest, UpdateChannel: info.Channel,
		FirmwareCurrent: info.FirmwareCurrent, FirmwareAvailable: info.FirmwareUpgrade, UpdateAvailable: info.Available,
	}, info.FirmwareUnsupported)
}

func (e *Engine) checkDevice(ctx context.Context, dev domain.Device, channel string, record bool) (UpdateStatus, error) {
	ctx, release, err := e.claimDeviceForOp(ctx, dev.ID)
	if err != nil {
		return UpdateStatus{}, err
	}
	defer release()

	sess, err := e.Dialer.Dial(ctx, dev)
	if err != nil {
		e.setDeviceStatus(ctx, dev.ID, domain.StatusUnreachable)
		return UpdateStatus{}, fmt.Errorf("%w: %w", ErrDeviceUnreachable, err)
	}
	defer sess.Close()
	up, ok := sess.(driver.Updater)
	if !ok {
		return UpdateStatus{}, fmt.Errorf("driver %q cannot check updates", dev.Driver)
	}
	info, err := up.CheckUpdate(ctx, channel)
	if err != nil {
		// The package server may be down while the router is still reachable.
		// Keep the failed check visible even if local inventory succeeds.
		if record && ctx.Err() == nil {
			if facts, readErr := sess.Facts(ctx); readErr == nil && facts.OSVersion != "" {
				if saveErr := e.updateFacts(ctx, dev.ID, facts); saveErr != nil {
					return UpdateStatus{}, fmt.Errorf("update check failed (%w), could not save local facts: %w", err, saveErr)
				}
			}
		}
		return UpdateStatus{}, err
	}
	if record {
		if err := e.recordUpdate(ctx, dev.ID, info); err != nil {
			return UpdateStatus{}, fmt.Errorf("could not save the update check: %w", err)
		}
	}
	return UpdateStatus{
		Installed: info.Installed, Latest: info.Latest,
		Channel: info.Channel, Available: info.Available,
		FirmwareCurrent: info.FirmwareCurrent, FirmwareUpgrade: info.FirmwareUpgrade,
	}, nil
}

// DeviceAdvisories is one device's outstanding security advisories.
type DeviceAdvisories struct {
	Device  string
	Version string
	Results []advisory.Result
}

// NeedsUpdate reports whether any result asks for action.
func (d DeviceAdvisories) NeedsUpdate() bool {
	for _, r := range d.Results {
		if r.Verdict == advisory.NeedsUpdate || r.Verdict == advisory.NoFixForTrain {
			return true
		}
	}
	return false
}

// SecurityAdvisories checks the fleet's recorded RouterOS versions against a
// locally mirrored advisory feed (roadmap A2a).
//
// It reads stored facts and a local file: no device is dialled and nothing
// calls home. This legacy file-based CLI workflow remains available offline;
// scheduled public-source monitoring is a separately enabled Security job.
//
// Devices whose version is unknown are returned too, with an Unknown verdict.
// Dropping them would let a device gonetik has never successfully read look
// exactly like a patched one.
func (e *Engine) SecurityAdvisories(ctx context.Context, feedPath string) ([]DeviceAdvisories, time.Duration, error) {
	feed, err := advisory.Load(feedPath)
	if err != nil {
		return nil, 0, err
	}
	devices, err := e.Store.ListDevices(ctx)
	if err != nil {
		return nil, 0, err
	}
	out := make([]DeviceAdvisories, 0, len(devices))
	for _, d := range devices {
		out = append(out, DeviceAdvisories{
			Device:  d.Name,
			Version: d.OSVersion,
			Results: feed.CheckAll(d.OSVersion),
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Device < out[j].Device })
	return out, feed.Age(time.Now()), nil
}
