package jobs

import (
	"context"

	"github.com/BlackVS/gonetik/internal/retention"
)

// DeleteBackup removes an explicitly selected stored artifact. A pending result
// means metadata is deleted and durable file cleanup will be retried.
func (e *Engine) DeleteBackup(ctx context.Context, deviceID, id int64, kind retention.Kind, expected, actor string) (pending bool, err error) {
	ctx, release, err := e.claimDeviceForOp(ctx, deviceID)
	if err != nil {
		return false, err
	}
	defer release()
	blobID, err := e.Store.DeleteBackupArtifact(ctx, deviceID, id, kind, expected, actor)
	if err != nil {
		return false, err
	}
	if kind != retention.Binary {
		return false, nil
	}
	if e.Blob == nil {
		return true, nil
	}
	removed, err := e.Store.DeletePrunedBlob(ctx, blobID, e.Blob.Delete)
	if err != nil {
		e.Logger.Warn("backup deleted; file cleanup will retry", "backup", id, "error", err)
		return true, nil
	}
	return !removed, nil
}
