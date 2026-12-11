package jobs

import (
	"context"
	"github.com/BlackVS/gonetik/internal/capability"
	"github.com/BlackVS/gonetik/internal/storageformat"
)

func (e *Engine) InspectS3Destination(ctx context.Context, id, revision int64) (storageformat.Inspection, error) {
	if e.StorageHealth == nil {
		return storageformat.Inspection{}, (capability.Set{}).Require(capability.S3)
	}
	return e.StorageHealth.Inspect(ctx, id, revision)
}
