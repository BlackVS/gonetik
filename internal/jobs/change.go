package jobs

import (
	"context"
	"github.com/BlackVS/gonetik/internal/capability"
	"github.com/BlackVS/gonetik/internal/changeops"
	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/driver"
	"github.com/BlackVS/gonetik/internal/secret"
)

type ChangePreview = changeops.ChangePreview
type ChangeApplyOptions = changeops.ChangeApplyOptions
type ChangeResult = changeops.ChangeResult
type ChangeRollbackResult = changeops.ChangeRollbackResult

const MassChangeThreshold = changeops.MassChangeThreshold

var ErrLockedOut = changeops.ErrLockedOut

func (e *Engine) ChangeRuntime() changeops.Runtime {
	return changeops.Runtime{Store: e.Store, Logger: e.Logger,
		Dial: func(ctx context.Context, dev domain.Device) (driver.Session, error) { return e.Dialer.Dial(ctx, dev) },
		Box:  func() *secret.Box { return e.Box }, ClaimDevice: e.claimDeviceForOp, LatestCanonicalSnapshot: e.latestCanonicalSnapshot,
		BackupDevice: e.BackupDevice, BinaryBackup: e.BinaryBackup, Restore: e.Restore, WaitForReturn: e.waitForReturn,
		UpdateFacts: e.updateFacts, SetPlanState: e.setChangePlanState, SetDeviceResult: e.setChangeDeviceResult, Emit: e.emit, Unreachable: ErrDeviceUnreachable}
}
func (e *Engine) PlanChange(ctx context.Context, title, script, createdBy string, sel domain.TargetSelector) (int64, error) {
	if e.Changes == nil {
		return 0, (capability.Set{}).Require(capability.Changes)
	}
	return e.Changes.PlanChange(ctx, title, script, createdBy, sel)
}
func (e *Engine) PreviewChange(ctx context.Context, id int64) ([]ChangePreview, error) {
	if e.Changes == nil {
		return nil, (capability.Set{}).Require(capability.Changes)
	}
	return e.Changes.PreviewChange(ctx, id)
}
func (e *Engine) ApplyChange(ctx context.Context, id int64, opts ChangeApplyOptions) ([]ChangeResult, error) {
	if e.Changes == nil {
		return nil, (capability.Set{}).Require(capability.Changes)
	}
	return e.Changes.ApplyChange(ctx, id, opts)
}
func (e *Engine) RollbackChange(ctx context.Context, id int64, devices []int64) ([]ChangeRollbackResult, error) {
	if e.Changes == nil {
		return nil, (capability.Set{}).Require(capability.Changes)
	}
	return e.Changes.RollbackChange(ctx, id, devices)
}
