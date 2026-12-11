package jobs

import (
	"context"
	"github.com/BlackVS/gonetik/internal/capability"
	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/externalcopy"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
)

type CopyRecipe = externalcopy.CopyRecipe
type CopyAdmission = externalcopy.CopyAdmission

func (e *Engine) ExternalCopyRuntime() externalcopy.Runtime {
	return externalcopy.Runtime{Store: e.Store, Logger: e.Logger, DataDir: func() string { return e.DataDir }, OwnerID: e.ownerID,
		Settings: e.S3DestinationSettings, Wake: e.poke, Emit: e.emit, ClaimDevice: e.claimDeviceNow,
		ReleaseDevice: e.releaseDeviceFull, MaintenanceAllowed: e.automaticMaintenanceAllowed}
}
func (e *Engine) EnqueueExternalCopy(ctx context.Context, deviceID, destinationID, revision int64, kinds []string, days int) (int64, bool, error) {
	if e.ExternalCopies == nil {
		return 0, false, (capability.Set{}).Require(capability.S3)
	}
	return e.ExternalCopies.EnqueueExternalCopy(ctx, deviceID, destinationID, revision, kinds, days)
}
func (e *Engine) ExternalCopyRecipe(ctx context.Context, def domain.JobDefinition) (CopyRecipe, error) {
	if e.ExternalCopies == nil {
		return CopyRecipe{}, (capability.Set{}).Require(capability.S3)
	}
	return e.ExternalCopies.ExternalCopyRecipe(ctx, def)
}
func (e *Engine) RunExternalCopyDefinition(ctx context.Context, id int64, version string, revision int64, scheduled bool) (CopyAdmission, error) {
	if e.ExternalCopies == nil {
		return CopyAdmission{FailureReason: "capability_unavailable"}, (capability.Set{}).Require(capability.S3)
	}
	return e.ExternalCopies.RunExternalCopyDefinition(ctx, id, version, revision, scheduled)
}
func (e *Engine) AbandonExternalCopy(ctx context.Context, id int64) (sqlite.ExternalCopy, error) {
	if e.ExternalCopies == nil {
		return sqlite.ExternalCopy{}, (capability.Set{}).Require(capability.S3)
	}
	return e.ExternalCopies.AbandonExternalCopy(ctx, id)
}
func (e *Engine) runExternalCopyCleanup(ctx context.Context) {
	if e.ExternalCopies != nil {
		e.ExternalCopies.Cleanup(ctx)
	}
}
func (e *Engine) cleanupFailedExternalCopies(ctx context.Context, after int64) int64 {
	if e.ExternalCopies == nil {
		return after
	}
	return e.ExternalCopies.CleanupOnce(ctx, after)
}
func (e *Engine) executeExternalCopy(ctx context.Context, run domain.JobRun) {
	if e.ExternalCopies == nil {
		// Dispatch checks before claiming; this guard also protects direct callers.
		e.Logger.Warn("external copy execution unavailable", "run", run.ID, "error", (capability.Set{}).Require(capability.S3))
		return
	}
	e.ExternalCopies.Execute(ctx, run)
}
