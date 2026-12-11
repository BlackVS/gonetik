package jobs

import (
	"context"
	"github.com/BlackVS/gonetik/internal/capability"
	"github.com/BlackVS/gonetik/internal/storageformat"
)

func (e *Engine) runS3Monitoring(ctx context.Context) {
	if e.StorageHealth != nil {
		e.StorageHealth.Monitor(ctx)
	}
}

func (e *Engine) monitorS3Once(ctx context.Context, inspect func(context.Context, int64, int64) (storageformat.Inspection, error), retryWait func(context.Context) error) (bool, error) {
	if e.StorageHealth == nil {
		return false, (capability.Set{}).Require(capability.S3)
	}
	return e.StorageHealth.MonitorOnce(ctx, inspect, retryWait)
}
