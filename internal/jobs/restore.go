package jobs

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"github.com/BlackVS/gonetik/internal/backupops"
	"time"

	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/driver"
)

// RestoreResult reports a restore outcome.
type RestoreResult = backupops.RestoreResult

// Restore loads a stored binary backup onto its device. It is destructive and
// reboots the router. Steps: take a fresh pre-restore safety backup, decrypt
// and verify the target blob, push it, drive /system backup load (reboot),
// then wait for the device to return and confirm reachability.
//
// The caller is responsible for the confirmation gate — Restore executes.
func (e *Engine) Restore(ctx context.Context, backupID int64) (RestoreResult, error) {
	var res RestoreResult
	if e.Blob == nil || e.Box == nil {
		return res, fmt.Errorf("restore requires the blob store (run under the daemon)")
	}

	meta, passwordRef, passwordSealed, err := e.Store.GetBinaryBackup(ctx, backupID)
	if err != nil {
		return res, fmt.Errorf("backup %d: %w", backupID, err)
	}
	dev, err := e.Store.GetDevice(ctx, meta.DeviceID)
	if err != nil {
		return res, err
	}
	ctx, release, err := e.claimDeviceForOp(ctx, dev.ID)
	if err != nil {
		return res, err
	}
	defer release()
	password, err := e.resolveBinaryBackupPassword(backupID, dev.ID, passwordRef, passwordSealed)
	if err != nil {
		return res, err
	}

	// Decrypt and verify the target blob BEFORE we touch the device.
	var buf bytes.Buffer
	if err := e.Blob.WithContext(ctx).Get(meta.BlobID, &buf); err != nil {
		return res, err
	}
	sum := sha256.Sum256(buf.Bytes())
	if got := hex.EncodeToString(sum[:]); got != meta.SHA256 {
		return res, fmt.Errorf("backup %d integrity check failed: blob sha256 %s != recorded %s", backupID, got, meta.SHA256)
	}
	res.RestoredFrom = backupID

	// Safety net: a fresh backup of the current state before we overwrite it.
	pre, err := e.BinaryBackup(ctx, dev, "pre_restore")
	if err != nil {
		return res, fmt.Errorf("pre-restore safety backup failed, aborting: %w", err)
	}
	res.PreBackupID = pre.BackupID

	sess, err := e.Dialer.Dial(ctx, dev)
	if err != nil {
		return res, fmt.Errorf("%w: %w", ErrDeviceUnreachable, err)
	}
	bb, ok := sess.(driver.BinaryBackuper)
	if !ok {
		sess.Close()
		return res, fmt.Errorf("driver %q cannot restore binary backups", dev.Driver)
	}

	name := fmt.Sprintf("gonetik-restore-%d", time.Now().UnixNano())
	remote := name + ".backup"
	if err := bb.PushFile(ctx, bytes.NewReader(buf.Bytes()), remote); err != nil {
		sess.Close()
		return res, fmt.Errorf("push backup: %w", err)
	}

	e.Logger.Warn("restoring binary backup — device will reboot",
		"device", dev.Name, "backup_id", backupID, "pre_restore_id", pre.BackupID)
	// LoadBackup answers the reboot prompt; the device reboots and drops the
	// session. We close our side and wait for it to return.
	loadErr := bb.LoadBackup(ctx, name, password)
	sess.Close()
	if loadErr != nil {
		// The push landed but the load didn't: take the file back off flash
		// rather than leaving it there (small-flash devices fill up).
		e.removeRemoteFile(ctx, dev, remote)
		return res, fmt.Errorf("load backup: %w", loadErr)
	}
	e.setDeviceStatus(context.WithoutCancel(ctx), dev.ID, domain.StatusUnreachable)

	facts, err := e.waitForReturn(ctx, dev, 4*time.Minute)
	if err != nil {
		return res, fmt.Errorf("device did not return after restore: %w", err)
	}
	res.Version = facts.OSVersion
	_ = e.updateFacts(context.WithoutCancel(ctx), dev.ID, facts)
	// The restored config predates the push, but the FILE is still on flash —
	// /system/backup/load restores configuration, not the filesystem. Without
	// this, every restore leaves another .backup behind forever.
	e.removeRemoteFile(ctx, dev, remote)
	e.Logger.Info("restore complete, device back online",
		"device", dev.Name, "os", facts.OSVersion)
	return res, nil
}

// removeRemoteFile deletes a file gonetik pushed to a device's flash.
// Best-effort: a leftover file wastes space but breaks nothing, so it must
// never turn a successful restore into a failure.
func (e *Engine) removeRemoteFile(ctx context.Context, dev domain.Device, remote string) {
	ctx = context.WithoutCancel(ctx)
	sess, err := e.Dialer.Dial(ctx, dev)
	if err != nil {
		e.Logger.Warn("could not remove the pushed backup file", "device", dev.Name, "file", remote, "error", err)
		return
	}
	defer sess.Close()
	bb, ok := sess.(driver.BinaryBackuper)
	if !ok {
		return
	}
	if err := bb.RemoveFile(ctx, remote); err != nil {
		e.Logger.Warn("could not remove the pushed backup file", "device", dev.Name, "file", remote, "error", err)
	}
}

// waitForReturn waits for a device to come back after a reboot-inducing
// action (restore, upgrade). It must not mistake the still-alive pre-reboot
// session for a successful return, so it works in two phases:
//
//  1. Wait (best-effort, capped) for the device to stop answering — proof the
//     reboot actually began. If we observe the drop, any later successful
//     connect is genuinely the rebooted device.
//  2. Wait for it to answer with facts. Accept only when we saw it drop OR
//     its uptime confirms a fresh boot (low relative to how long we've waited)
//     — so a fast reboot whose drop we missed is still accepted, while the
//     old high-uptime session is rejected and we keep waiting.
func (e *Engine) waitForReturn(ctx context.Context, dev domain.Device, timeout time.Duration) (driver.Facts, error) {
	deadline := time.Now().Add(timeout)

	// Phase 1: observe the device go down. Cap this so a genuinely fast reboot
	// (down and back before we notice) doesn't burn the whole budget.
	downCap := time.Now().Add(minDuration(timeout/3, 60*time.Second))
	sawDown := false
	var probe driver.Session
	defer func() {
		if probe != nil {
			probe.Close()
		}
	}()
	for time.Now().Before(downCap) {
		probeCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
		var err error
		if probe == nil {
			probe, err = e.Dialer.Dial(probeCtx, dev)
		}
		if err == nil {
			_, err = probe.Facts(probeCtx)
		}
		cancel()
		if err != nil {
			sawDown = true
			break
		}
		if !sleepCtx(ctx, minDuration(10*time.Second, time.Until(downCap))) {
			return driver.Facts{}, ctx.Err()
		}
	}
	if probe != nil {
		probe.Close()
		probe = nil
	}

	// freshLimit: an uptime below this means "recently booted" rather than the
	// long-running pre-reboot session (routers are typically up for days).
	freshLimit := timeout + time.Minute

	var lastErr error
	for time.Now().Before(deadline) {
		dctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		sess, err := e.Dialer.Dial(dctx, dev)
		if err == nil {
			facts, ferr := sess.Facts(dctx)
			sess.Close()
			cancel()
			if ferr == nil {
				if sawDown || (facts.Uptime > 0 && facts.Uptime < freshLimit) {
					return facts, nil
				}
				// Still the pre-reboot session (high uptime, drop not yet seen).
				lastErr = fmt.Errorf("device answered but has not rebooted yet (uptime %s)", facts.Uptime)
			} else {
				lastErr = ferr
			}
		} else {
			lastErr = err
			cancel()
		}
		if !sleepCtx(ctx, minDuration(10*time.Second, time.Until(deadline))) {
			return driver.Facts{}, ctx.Err()
		}
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("timeout")
	}
	return driver.Facts{}, lastErr
}

// sleepCtx sleeps for d unless ctx is cancelled first; returns false on cancel.
func sleepCtx(ctx context.Context, d time.Duration) bool {
	select {
	case <-ctx.Done():
		return false
	case <-time.After(d):
		return true
	}
}

func minDuration(a, b time.Duration) time.Duration {
	if a < b {
		return a
	}
	return b
}
