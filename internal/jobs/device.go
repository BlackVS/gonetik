package jobs

import (
	"context"
	"fmt"

	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/driver"
)

// RefreshFacts connects to the device, refreshes its stored facts, and
// returns them — the single implementation behind the CLI's `device check`
// and the REST POST /devices/{id}/check. The device is claimed for the
// duration so the probe can't interleave with a running operation.
func (e *Engine) RefreshFacts(ctx context.Context, dev domain.Device) (driver.Facts, error) {
	devCtx, release, err := e.claimDeviceForOp(ctx, dev.ID)
	if err != nil {
		return driver.Facts{}, err
	}
	defer release()

	sess, err := e.Dialer.Dial(devCtx, dev)
	if err != nil {
		e.setDeviceStatus(context.WithoutCancel(devCtx), dev.ID, domain.StatusUnreachable)
		return driver.Facts{}, fmt.Errorf("%w: %w", ErrDeviceUnreachable, err)
	}
	defer sess.Close()
	facts, err := sess.Facts(devCtx)
	if err != nil {
		return driver.Facts{}, err
	}
	if err := e.updateFacts(devCtx, dev.ID, facts); err != nil {
		return facts, err
	}
	return facts, nil
}

// RemoveDevice deletes a device and everything recorded about it (snapshots,
// binary-backup rows, host key pin, group memberships, WireGuard records, job
// runs — all via FK cascade). By default the device's encrypted binary-backup
// blobs are purged from the blob store too; keepBlobs leaves the files on
// disk, though without their DB rows they are no longer restorable through
// gonetik. Removal is refused while the device is part of a running campaign
// or an applying change plan, and waits out any in-flight single operation
// via the device claim.
func (e *Engine) RemoveDevice(ctx context.Context, dev domain.Device, keepBlobs bool) error {
	if op, err := e.Store.DeviceActiveOperation(ctx, dev.ID); err != nil {
		return err
	} else if op != "" {
		return fmt.Errorf("device %s is part of %s; finish or abort it first", dev.Name, op)
	}
	ctx, release, err := e.claimDeviceForOp(ctx, dev.ID)
	if err != nil {
		return err
	}
	defer release()

	ctx, releaseArtifacts, err := e.Store.AcquireArtifacts(ctx, true)
	if err != nil {
		return err
	}
	defer releaseArtifacts()

	blobIDs, err := e.Store.DeviceBlobIDs(ctx, dev.ID)
	if err != nil {
		return err
	}
	// Rows first, blob files second: a leaked file is recoverable garbage,
	// while rows referencing deleted files would be broken restore promises.
	if err := e.Store.DeleteDevice(ctx, dev.ID); err != nil {
		return err
	}
	if !keepBlobs && e.Blob != nil {
		for _, id := range blobIDs {
			if err := e.Blob.Delete(id); err != nil {
				e.Logger.Warn("could not delete backup blob", "device", dev.Name, "blob", id, "error", err)
			}
		}
	}
	e.Logger.Info("device removed", "device", dev.Name, "blobs_purged", !keepBlobs)
	return nil
}
