package jobs

import (
	"context"
	"fmt"
	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/snapshot"
)

// latestCanonicalSnapshot fails closed when metadata cannot be read.
func (e *Engine) latestCanonicalSnapshot(ctx context.Context, deviceID int64) (canon string, meta domain.ConfigSnapshot, err error) {
	id, _, err := e.Store.LatestSnapshotMeta(ctx, deviceID)
	if err != nil {
		return "", domain.ConfigSnapshot{Sensitive: true}, err
	}
	if id == 0 {
		return "", domain.ConfigSnapshot{Sensitive: true}, fmt.Errorf("no snapshot")
	}
	meta, err = e.Store.GetSnapshotMeta(ctx, id)
	if err != nil {
		return "", domain.ConfigSnapshot{ID: id, Sensitive: true}, err
	}
	_, canonZ, err := e.Store.SnapshotBlobs(ctx, id)
	if err != nil {
		return "", meta, err
	}
	text, err := snapshot.Decompress(canonZ)
	return text, meta, err
}
