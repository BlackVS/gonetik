package routeros

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/BlackVS/gonetik/deps/gotik-core/rosclient"
	"github.com/BlackVS/gonetik/deps/gotik-core/roscmd"
	"github.com/BlackVS/gonetik/deps/gotik-core/rosparse"

	"github.com/BlackVS/gonetik/internal/driver"
	"github.com/BlackVS/gonetik/internal/rosver"
)

func (s *session) ReadUpdateState(ctx context.Context) (driver.UpdateInfo, error) {
	st, err := s.updateState(ctx)
	if err != nil {
		return driver.UpdateInfo{}, err
	}
	if st.channel == "" || st.installed == "" {
		return driver.UpdateInfo{}, fmt.Errorf("router did not report its channel and installed version")
	}
	return driver.UpdateInfo{Channel: st.channel, Installed: st.installed, Latest: st.latest}, nil
}

var (
	_ driver.Updater  = (*session)(nil)
	_ driver.Rebooter = (*session)(nil)
)

// CheckUpdate runs check-for-updates and polls the async result until it
// resolves to a terminal status. RouterOS's check-for-updates returns
// immediately with status "finding out latest version..."; the real answer
// ("New version is available" / "System is already up to date" / an error)
// appears a few seconds later.
//
// An empty channel means "whatever chain the device is already on" and writes
// nothing — a check must not change what it is checking. Naming a channel
// switches the device to it, permanently, and only when it is not already
// there.
func (s *session) CheckUpdate(ctx context.Context, channel string) (driver.UpdateInfo, error) {
	var info driver.UpdateInfo

	before, err := s.updateState(ctx)
	if err != nil {
		return info, err
	}
	// Only write when the device is not already on the requested chain. This
	// keeps the common "check the chain I asked for" case free of writes too,
	// not just the empty-channel one.
	switchedChain := false
	if channel != "" && channel != before.channel {
		qChan, qerr := roscmd.Quote(channel)
		if qerr != nil {
			return info, qerr
		}
		if _, serr := s.runner.Run(ctx, "/system/package/update/set channel="+qChan); serr != nil {
			return info, fmt.Errorf("set channel: %w", serr)
		}
		switchedChain = true
	}
	if _, err := s.runner.Run(ctx, "/system/package/update/check-for-updates once"); err != nil {
		return info, fmt.Errorf("check-for-updates: %w", err)
	}
	// `set` does not clear status or latest-version, and check-for-updates
	// resolves asynchronously — MikroTik's own automation sleeps before
	// reading. So right after a chain switch the first print can still carry
	// the PREVIOUS chain's answer, which would offer a version from a chain
	// the device is no longer on. Give it the poll interval before believing
	// anything; the empty-channel path needs no such wait, since a stale
	// answer there is at least from the same chain.
	if switchedChain {
		select {
		case <-ctx.Done():
			return info, ctx.Err()
		case <-time.After(2 * time.Second):
		}
	}

	deadline := time.Now().Add(30 * time.Second)
	for {
		out, err := s.runner.Run(ctx, "/system/package/update/print")
		if err != nil {
			return info, err
		}
		kv := rosparse.ParseKV(out)
		info.Channel = kv["channel"]
		info.Installed = kv["installed-version"]
		info.Latest = kv["latest-version"]
		status := kv["status"]

		switch {
		case strings.Contains(strings.ToLower(status), "finding out"),
			strings.TrimSpace(status) == "":
			// still resolving
		case strings.HasPrefix(strings.ToUpper(status), "ERROR"):
			return info, fmt.Errorf("check-for-updates: %s", status)
		default:
			// Terminal: "New version is available", "System is already up to
			// date", or anything else the device settles on.
			info.Available = updateAvailable(info.Installed, info.Latest,
				strings.Contains(status, "New version is available"))
			s.fillFirmware(ctx, &info)
			return info, nil
		}

		if time.Now().After(deadline) {
			return info, fmt.Errorf("check-for-updates timed out (status %q)", status)
		}
		select {
		case <-ctx.Done():
			return info, ctx.Err()
		case <-time.After(2 * time.Second):
		}
	}
}

// DownloadInstall downloads the pending update and installs it, which reboots
// the device. Like a restore, the reboot drops the connection — that is the
// expected signal; callers wait for the device to return and verify the
// version. A CLI error (e.g. nothing to install) is returned without waiting.
func (s *session) DownloadInstall(ctx context.Context) error {
	out, err := s.runner.Run(ctx, "/system/package/update/install")
	low := strings.ToLower(out)
	if strings.Contains(low, "downloaded, please reboot") || strings.Contains(low, "rebooting") {
		return nil
	}
	var rerr *rosclient.RouterError
	if errors.As(err, &rerr) {
		return fmt.Errorf("update install rejected: %w", rerr)
	}
	if err != nil {
		// Transport dropped as the device rebooted — treat as issued.
		return nil
	}
	// No error and no reboot marker: the install likely proceeds to reboot
	// asynchronously; accept it and let wait-for-return confirm.
	return nil
}

// fillFirmware annotates an update check with the RouterBOOT versions from
// /system/routerboard. Best-effort: on CHR/x86 the menu doesn't exist and the
// fields simply stay empty — firmware info must never fail an update check.
func (s *session) fillFirmware(ctx context.Context, info *driver.UpdateInfo) {
	out, err := s.runner.Run(ctx, "/system/routerboard/print")
	if err == nil {
		rb := rosparse.ParseKV(out)
		info.FirmwareCurrent, info.FirmwareUpgrade = boardVersions(rb)
		info.FirmwareUnsupported = strings.EqualFold(strings.TrimSpace(rb["routerboard"]), "no")
	}
	// A failed read alone cannot distinguish a permissions error from CHR.
	if info.FirmwareCurrent != "" || info.FirmwareUnsupported || ctx.Err() != nil {
		return
	}
	if resource, err := s.runner.Run(ctx, "/system/resource/print"); err == nil {
		info.FirmwareUnsupported = boardless(rosparse.ParseKV(resource)["board-name"])
	}
}

func boardless(name string) bool {
	board := strings.ToLower(strings.TrimSpace(name))
	return board == "chr" || strings.HasPrefix(board, "chr ") || board == "x86"
}

func boardVersions(kv map[string]string) (string, string) {
	if !strings.EqualFold(strings.TrimSpace(kv["routerboard"]), "yes") || kv["current-firmware"] == "" {
		return "", ""
	}
	return kv["current-firmware"], kv["upgrade-firmware"]
}

// FirmwareStatus is strict on hardware so an unreadable result cannot pass
// activation verification. CHR/x86 have no RouterBOARD menu.
func (s *session) FirmwareStatus(ctx context.Context) (driver.FirmwareStatus, error) {
	out, err := s.runner.Run(ctx, "/system/routerboard/print")
	if err != nil {
		facts, factsErr := s.Facts(ctx)
		if factsErr == nil && boardless(facts.Board) {
			return driver.FirmwareStatus{}, nil
		}
		return driver.FirmwareStatus{}, fmt.Errorf("read RouterBOARD firmware: %w", err)
	}
	kv := rosparse.ParseKV(out)
	if strings.EqualFold(kv["routerboard"], "no") {
		return driver.FirmwareStatus{}, nil
	}
	if !strings.EqualFold(kv["routerboard"], "yes") || kv["current-firmware"] == "" || kv["upgrade-firmware"] == "" {
		return driver.FirmwareStatus{}, fmt.Errorf("RouterBOARD firmware versions could not be read")
	}
	return driver.FirmwareStatus{Supported: true, Current: kv["current-firmware"], Available: kv["upgrade-firmware"]}, nil
}

// UpgradeFirmware returns success only after issuing the firmware command.
// The caller handles boardless devices through FirmwareStatus before staging.
func (s *session) UpgradeFirmware(ctx context.Context) error {
	out, err := s.runner.Run(ctx, "/system/routerboard/print")
	if err != nil {
		return fmt.Errorf("cannot confirm RouterBOARD before staging: %w", err)
	}
	if !strings.EqualFold(rosparse.ParseKV(out)["routerboard"], "yes") {
		return fmt.Errorf("device did not confirm RouterBOARD support before staging")
	}
	out, err = s.runner.Run(ctx, "/system/routerboard/upgrade")
	if err == nil {
		err = updateCommandError(out)
	}
	if err != nil {
		return fmt.Errorf("routerboard upgrade: %w", err)
	}
	return nil
}

// Reboot restarts the device. Over a non-interactive exec channel RouterOS
// does not prompt for confirmation; the reboot may drop the connection as the
// command completes — that transport drop is the expected success signal
// (mirrors LoadBackup/DownloadInstall). A RouterOS CLI error is a failure.
func (s *session) Reboot(ctx context.Context) error {
	out, err := s.runner.Run(ctx, "/system/reboot")
	if outputErr := updateCommandError(out); outputErr != nil {
		return fmt.Errorf("reboot rejected: %w", outputErr)
	}
	var rerr *rosclient.RouterError
	if errors.As(err, &rerr) {
		return fmt.Errorf("reboot rejected: %w", rerr)
	}
	// nil or a bare transport drop: the reboot was issued; callers confirm
	// via wait-for-return.
	return nil
}

// RouterOS can emit permission refusals that the shared CLI parser does not
// recognize. Keep the check anchored to a complete diagnostic line.
func updateCommandError(out string) error {
	if err := rosclient.CheckOutput(out); err != nil {
		return err
	}
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(strings.ToLower(line), "not enough permissions") {
			return fmt.Errorf("%s", line)
		}
	}
	return nil
}

// updateState is what `/system/package/update` currently holds, read without
// changing anything.
type updateState struct {
	channel, installed, latest, status string
}

func (s *session) updateState(ctx context.Context) (updateState, error) {
	out, err := s.runner.Run(ctx, "/system/package/update/print")
	if err != nil {
		return updateState{}, err
	}
	kv := rosparse.ParseKV(out)
	return updateState{
		channel:   kv["channel"],
		installed: kv["installed-version"],
		latest:    kv["latest-version"],
		status:    kv["status"],
	}, nil
}

// updateAvailable decides whether the offered version is an UPGRADE.
//
// RouterOS reports whether the chain offers a version that differs from the
// installed one, which is not the same question: MikroTik documents switching
// to an older chain as the way to DOWNGRADE, so "a version is available" is
// true when the offer is older. gonetik hands this answer to a path that
// reboots routers unattended, and the previous string inequality
// (`latest != installed`) would have called that an update.
//
// It falls back to the device's own verdict only when a version cannot be
// placed — never guessing a direction it could not establish, and never
// silently losing an update on a version string rosver does not know.
func updateAvailable(installed, latest string, deviceSaysAvailable bool) bool {
	if latest == "" {
		return false
	}
	iv, ierr := rosver.Parse(installed)
	lv, lerr := rosver.Parse(latest)
	if ierr != nil || lerr != nil {
		return deviceSaysAvailable
	}
	return rosver.Less(iv, lv)
}
