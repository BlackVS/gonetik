package jobs

import (
	"context"
	"fmt"
	"github.com/BlackVS/gonetik/internal/backupops"
	"time"

	"github.com/BlackVS/gonetik/internal/configaudit"
	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/driver"
	"github.com/BlackVS/gonetik/internal/events"
	"github.com/BlackVS/gonetik/internal/notify"
	"github.com/BlackVS/gonetik/internal/rosver"
	"github.com/BlackVS/gonetik/internal/snapshot"
)

// configBackupTask pulls /export, detects change, and stores a snapshot.
func configBackupTask(ctx context.Context, e *Engine, run domain.JobRun) (string, error) {
	dev, err := e.Store.GetDevice(ctx, run.DeviceID)
	if err != nil {
		return "", err
	}
	sensitive := e.defParams(ctx, run)["sensitive"] == "true"
	reason := domain.ReasonScheduled
	if run.DefinitionID == 0 {
		reason = domain.ReasonManual
	}
	res, err := e.backupDevice(ctx, dev, sensitive, reason, run.ID, run.ProtectBackup)
	if err != nil {
		return "", err
	}
	summary := res.Summary()
	if run.ProtectBackup {
		summary = fmt.Sprintf("protected config backup %d stored", res.SnapshotID)
	}
	if res.ConfigCheckError != "" {
		return summary + "; Config checks need attention: " + res.ConfigCheckError, nil
	}
	return summary, nil
}

// updateCheckTask refreshes a device's available-update status and records it
// on the device row. A webhook fires when an update newly becomes available
// (or a different, newer version replaces the one already offered) — never
// repeatedly for the same known-available version.
func updateCheckTask(ctx context.Context, e *Engine, run domain.JobRun) (string, error) {
	dev, err := e.Store.GetDevice(ctx, run.DeviceID)
	if err != nil {
		return "", err
	}
	// Empty means "the chain the device is already on". This runs unattended
	// across the fleet, so defaulting to stable here would quietly move every
	// long-term router onto the stable chain.
	channel := e.defParams(ctx, run)["channel"]
	st, err := e.CheckDevice(ctx, dev, channel)
	if err != nil {
		return "", err
	}
	if err := e.Store.RecordDeviceUpdateCheck(ctx, dev.ID, st.Installed, st.Latest, st.Channel, st.FirmwareCurrent, st.FirmwareUpgrade, st.Available); err != nil {
		return "", err
	}
	if st.Available && (!dev.UpdateAvailable || dev.LatestVersion != st.Latest) {
		if nerr := e.Notifier.Notify(ctx, notify.Event{
			Type: "update_available", Device: dev.Name, DeviceID: dev.ID,
			At: time.Now().UTC(), Version: st.Latest,
		}); nerr != nil {
			e.Logger.Warn("notify failed", "device", dev.Name, "error", nerr)
		}
	}
	return fmt.Sprintf("installed=%s latest=%s available=%t channel=%s",
		st.Installed, st.Latest, st.Available, st.Channel), nil
}

// factsTask refreshes device facts.
func factsTask(ctx context.Context, e *Engine, run domain.JobRun) (string, error) {
	dev, err := e.Store.GetDevice(ctx, run.DeviceID)
	if err != nil {
		return "", err
	}
	sess, err := e.Dialer.Dial(ctx, dev)
	if err != nil {
		e.setDeviceStatus(ctx, dev.ID, domain.StatusUnreachable)
		return "", fmt.Errorf("%w: %w", ErrDeviceUnreachable, err)
	}
	defer sess.Close()
	facts, err := sess.Facts(ctx)
	if err != nil {
		return "", err
	}
	if err := e.updateFacts(ctx, dev.ID, facts); err != nil {
		return "", err
	}
	return fmt.Sprintf("%s %s %s", facts.Identity, facts.OSVersion, facts.Board), nil
}

// BackupResult reports one config backup outcome.
type BackupResult = backupops.BackupResult

// Summary is the human/run-output form of the result.

// BackupDevice is the config-backup core, shared by the queue task and the
// CLI's direct path: dial, refresh facts, export, canonicalize, compare with
// the previous snapshot of the same export mode, store when new, changed or
// carrying fresh version evidence,
// and notify on change.
func (e *Engine) BackupDevice(ctx context.Context, dev domain.Device, sensitive bool, reason domain.SnapshotReason, runID int64) (BackupResult, error) {
	return e.backupDevice(ctx, dev, sensitive, reason, runID, false)
}

func (e *Engine) backupDevice(ctx context.Context, dev domain.Device, sensitive bool, reason domain.SnapshotReason, runID int64, protected bool) (res BackupResult, resultErr error) {
	started := time.Now().UTC()
	defer func() {
		if resultErr != nil {
			saveCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer cancel()
			if err := e.Store.RecordConfigCheckAttempt(saveCtx, dev.ID, started, "Configuration collection failed; the previous assessment is historical. See run history."); err != nil {
				e.Logger.Warn("could not record failed collection", "device", dev.ID, "error", err)
			}
		}
	}()

	ctx, release, err := e.claimDeviceForOp(ctx, dev.ID)
	if err != nil {
		return res, err
	}
	defer release()

	sess, err := e.Dialer.Dial(ctx, dev)
	if err != nil {
		e.setDeviceStatus(ctx, dev.ID, domain.StatusUnreachable)
		return res, fmt.Errorf("%w: %w", ErrDeviceUnreachable, err)
	}
	defer sess.Close()

	facts, err := sess.Facts(ctx)
	if err != nil {
		return res, fmt.Errorf("facts: %w", err)
	}
	if err := e.updateFacts(ctx, dev.ID, facts); err != nil {
		return res, err
	}

	exporter, ok := sess.(driver.ConfigExporter)
	if !ok {
		return res, fmt.Errorf("driver %q cannot export configuration", dev.Driver)
	}
	raw, err := exporter.Export(ctx, sensitive)
	if err != nil {
		return res, err
	}

	var canon snapshot.Canonicalizer
	export := canon.Canonicalize(raw)
	hash := export.Hash()

	prevID, prevHash, err := e.Store.LatestSnapshotMetaForMode(ctx, dev.ID, sensitive)
	if err != nil {
		return res, err
	}
	if prevID != 0 && prevHash == hash && !protected {
		previous, err := e.Store.GetSnapshotMeta(ctx, prevID)
		if err != nil {
			return res, err
		}
		currentVersion, currentErr := configaudit.ParseVersion(facts.OSVersion)
		previousVersion, previousErr := configaudit.ParseVersion(previous.OSVersion)
		newVersionEvidence := currentErr == nil && (previousErr != nil || rosver.Compare(currentVersion, previousVersion) != 0)
		if !previous.Protected && !newVersionEvidence {
			if err := e.Store.MarkSnapshotChecked(ctx, prevID); err != nil {
				return res, err
			}
			e.checkCapturedConfig(ctx, dev.ID, prevID, runID, &res)
			return res, nil
		}
		// Keep the protected capture independent from the ordinary history.
		// Version evidence belongs to this fresh capture, never to the older
		// artifact, even when both exports have the same canonical text.
	}

	res.First = prevID == 0
	res.Changed = !res.First && prevHash != hash
	if res.Changed {
		_, prevCanonZ, err := e.Store.SnapshotBlobs(ctx, prevID)
		if err != nil {
			return res, err
		}
		prevCanon, err := snapshot.Decompress(prevCanonZ)
		if err != nil {
			return res, err
		}
		res.Diff = snapshot.Render(canon.Diff(canon.Canonicalize(prevCanon), export))
	}

	res.SnapshotID, err = e.Store.InsertSnapshot(ctx, domain.ConfigSnapshot{
		DeviceID:  dev.ID,
		SHA256:    hash,
		OSVersion: facts.OSVersion,
		Changed:   res.Changed,
		Reason:    reason,
		JobRunID:  runID,
		Sensitive: sensitive,
		Protected: protected,
	}, snapshot.Compress(raw), snapshot.Compress(export.Text()))
	if err != nil {
		return res, err
	}
	e.emit(events.Event{Type: events.TypeSnapshot, DeviceID: dev.ID, SnapshotID: res.SnapshotID,
		Detail: reasonDetail(res.Changed)})

	if res.Changed {
		event := notify.Event{
			Type: "config_changed", Device: dev.Name, DeviceID: dev.ID,
			SnapshotID: res.SnapshotID, At: time.Now().UTC(), Diff: res.Diff,
		}
		if sensitive {
			// External destinations do not inherit permission to read secrets.
			// Keep the stored artifact and caller's diff intact.
			event.Diff = ""
			event.Summary = "Configuration changed. Diff withheld because the backup contains sensitive values."
		}
		if nerr := e.Notifier.Notify(ctx, event); nerr != nil {
			// A lost notification must never fail a stored backup.
			e.Logger.Warn("notify failed", "device", dev.Name, "error", nerr)
		}
	}
	e.checkCapturedConfig(ctx, dev.ID, res.SnapshotID, runID, &res)
	return res, nil
}

func reasonDetail(changed bool) string {
	if changed {
		return "changed"
	}
	return "unchanged"
}

func (e *Engine) updateFacts(ctx context.Context, deviceID int64, f driver.Facts) error {
	if err := e.Store.UpdateDeviceFacts(ctx, deviceID, domain.Device{
		OSVersion: f.OSVersion, Board: f.Board, Serial: f.Serial, Arch: f.Arch,
	}); err != nil {
		return err
	}
	// UpdateDeviceFacts sets status=up as part of the same write.
	e.emit(events.Event{Type: events.TypeDeviceStatus, DeviceID: deviceID, State: string(domain.StatusUp)})
	return nil
}
