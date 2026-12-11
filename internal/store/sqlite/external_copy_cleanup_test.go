package sqlite

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/BlackVS/gonetik/internal/domain"
)

func TestFailedExternalCopyCleanupPagesAndFences(t *testing.T) {
	s, device, destination, intent := copyFixture(t)
	ctx := context.Background()
	var ids []int64
	for i := 0; i < 11; i++ {
		id, _, err := s.EnqueueExternalCopy(ctx, device, 0, destination, 1, intent)
		if err != nil {
			t.Fatal(err)
		}
		if err = s.FinishRun(ctx, id, domain.JobFailed, "", "original failure"); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	// A queued retry and an already closed copy are never cleanup candidates.
	if _, err := s.db.ExecContext(ctx, "UPDATE job_runs SET state='queued' WHERE id=?", ids[0]); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.ExecContext(ctx, "UPDATE external_copies SET closed=1 WHERE run_id=?", ids[1]); err != nil {
		t.Fatal(err)
	}
	page, err := s.FailedExternalCopiesAfter(ctx, 0, 8)
	if err != nil || len(page) != 8 || page[0] != ids[2] || page[7] != ids[9] {
		t.Fatal(page, err)
	}
	page, err = s.FailedExternalCopiesAfter(ctx, page[7], 8)
	if err != nil || len(page) != 1 || page[0] != ids[10] {
		t.Fatal(page, err)
	}
	if _, err = s.ClaimFailedExternalCopy(ctx, ids[2], "cleanup"); !errors.Is(err, ErrCopyFence) {
		t.Fatal("claimed without a lease", err)
	}
	if ok, err := s.AcquireDeviceLock(ctx, device, "cleanup", time.Minute); err != nil || !ok {
		t.Fatal(err)
	}
	for _, id := range ids[:2] {
		if _, err = s.ClaimFailedExternalCopy(ctx, id, "cleanup"); !errors.Is(err, ErrCopyFence) {
			t.Fatal("claimed ineligible copy", id, err)
		}
	}
	first, err := s.ClaimFailedExternalCopy(ctx, ids[2], "cleanup")
	if err != nil {
		t.Fatal(err)
	}
	second, err := s.ClaimFailedExternalCopy(ctx, ids[2], "cleanup")
	if err != nil {
		t.Fatal(err)
	}
	if err = s.SaveExternalCopyCleanup(ctx, first, "cleanup"); !errors.Is(err, ErrCopyFence) {
		t.Fatal("stale cleanup wrote", err)
	}
	if err = s.ReleaseDeviceLock(ctx, device, "cleanup"); err != nil {
		t.Fatal(err)
	}
	if err = s.SaveExternalCopyCleanup(ctx, second, "cleanup"); !errors.Is(err, ErrCopyFence) {
		t.Fatal("expired owner wrote", err)
	}
}
