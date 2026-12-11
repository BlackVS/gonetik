package jobs

import "context"

func (e *Engine) pruneBlobFiles(ctx context.Context) {
	e.drainBlobFiles(ctx, e.Store.PendingBlobDeletions)
}

func (e *Engine) drainBlobFiles(ctx context.Context, pending func(context.Context, string) ([]string, error)) {
	var after string
	for {
		ids, err := pending(ctx, after)
		if err != nil {
			e.Logger.Error("list pruned backup blobs", "error", err)
			return
		}
		if len(ids) == 0 {
			return
		}
		for _, id := range ids {
			if ctx.Err() != nil {
				return
			}
			if _, err := e.Store.DeletePrunedBlob(ctx, id, e.Blob.Delete); err != nil {
				e.Logger.Warn("could not delete pruned backup blob; will retry", "blob", id, "error", err)
			}
			after = id
		}
	}
}
