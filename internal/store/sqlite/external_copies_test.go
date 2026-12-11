package sqlite

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/BlackVS/gonetik/internal/domain"
	s3copy "github.com/BlackVS/gonetik/internal/storageformat"
)

func copyFixture(t *testing.T) (*Store, int64, int64, ExternalCopyIntent) {
	t.Helper()
	s := openTest(t)
	ctx := context.Background()
	device, err := s.CreateDevice(ctx, domain.Device{Name: "copy-router", Address: "192.0.2.1", Driver: "routeros"})
	if err != nil {
		t.Fatal(err)
	}
	destination, err := s.SaveS3Destination(ctx, 0, 0, "copy-destination", "admin", func(int64) ([]byte, error) { return []byte("sealed"), nil })
	if err != nil {
		t.Fatal(err)
	}
	return s, device, destination, ExternalCopyIntent{Destination: s3copy.Destination{Endpoint: "https://storage.invalid", Region: "region", Bucket: "backups"}, Recipient: "public-fixture", Kinds: []string{"plain"}, MinimumDays: 7, Format: 1, Limits: json.RawMessage(`{}`), Device: CopyDeviceIdentity{ID: device}}
}

func TestExternalCopyAdmissionAndDeletionGuards(t *testing.T) {
	s, d, dst, intent := copyFixture(t)
	ctx := context.Background()
	id, added, err := s.EnqueueExternalCopy(ctx, d, 0, dst, 1, intent)
	if err != nil || !added {
		t.Fatal(id, added, err)
	}
	same, added, err := s.EnqueueExternalCopy(ctx, d, 0, dst, 1, intent)
	if err != nil || added || same != id {
		t.Fatal("duplicate", same, added, err)
	}
	if _, err = s.MarkRunning(ctx, id); err != nil {
		t.Fatal(err)
	}
	same, added, err = s.EnqueueExternalCopy(ctx, d, 0, dst, 1, intent)
	if err != nil || added || same != id {
		t.Fatal("running duplicate", same, added, err)
	}
	intent.MinimumDays = 8
	other, added, err := s.EnqueueExternalCopy(ctx, d, 0, dst, 1, intent)
	if err != nil || !added || other == id {
		t.Fatal("different intent collapsed", other, added, err)
	}
	if _, _, err = s.EnqueueExternalCopy(ctx, d, 0, dst, 2, intent); !errors.Is(err, ErrS3DestinationConflict) {
		t.Fatal("stale settings accepted", err)
	}
	if _, _, err = s.EnqueueRun(ctx, domain.JobExternalCopy, d, 0); err == nil {
		t.Fatal("generic admission bypass")
	}
	for _, query := range []string{"DELETE FROM s3_destinations", "DELETE FROM devices", "DELETE FROM job_runs"} {
		if _, err = s.db.ExecContext(ctx, query); err == nil {
			t.Fatal("unfinished operation deleted", query)
		}
	}
	var count int
	if err = s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM job_runs").Scan(&count); err != nil || count != 2 {
		t.Fatal("partial queue insertion", count, err)
	}
}

func TestExternalCopyCrashesConsumeAttemptsAndFenceWrites(t *testing.T) {
	s, d, dst, intent := copyFixture(t)
	ctx := context.Background()
	id, _, err := s.EnqueueExternalCopy(ctx, d, 0, dst, 1, intent)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := s.AcquireDeviceLock(ctx, d, "owner", time.Hour); err != nil || !ok {
		t.Fatal(err)
	}
	var previous ExternalCopy
	for attempt := 1; attempt <= 3; attempt++ {
		if ok, err := s.MarkRunning(ctx, id); err != nil || !ok {
			t.Fatal(err)
		}
		c, err := s.BeginExternalCopy(ctx, id, "owner")
		if err != nil || c.Attempts != attempt {
			t.Fatal(c, err)
		}
		if previous.Fence != "" {
			if err = s.SaveExternalCopy(ctx, previous, "owner"); !errors.Is(err, ErrCopyFence) {
				t.Fatal("stale attempt wrote", err)
			}
		}
		previous = c
		if _, err = s.RequeueStale(ctx); err != nil {
			t.Fatal(err)
		}
	}
	run, err := s.RunByID(ctx, id)
	if err != nil || run.Attempt != 0 {
		t.Fatal("generic semantics changed", run, err)
	}
	if _, err = s.MarkRunning(ctx, id); err != nil {
		t.Fatal(err)
	}
	c, err := s.BeginExternalCopy(ctx, id, "owner")
	if err != nil || c.Attempts != 3 {
		t.Fatal("crash counter refunded", c, err)
	}
	if err = s.ReleaseDeviceLock(ctx, d, "owner"); err != nil {
		t.Fatal(err)
	}
	if err = s.SaveExternalCopy(ctx, c, "owner"); !errors.Is(err, ErrCopyFence) {
		t.Fatal("lost lease wrote", err)
	}
	if err = s.FinishExternalCopy(ctx, c, "owner", domain.JobSucceeded, time.Time{}); !errors.Is(err, ErrCopyFence) {
		t.Fatal("lost lease finished", err)
	}
}

func TestExternalCopyStagingReservationBound(t *testing.T) {
	s, d, dst, intent := copyFixture(t)
	ctx := context.Background()
	if ok, err := s.AcquireDeviceLock(ctx, d, "owner", time.Hour); err != nil || !ok {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		intent.MinimumDays = 7 + i
		id, _, err := s.EnqueueExternalCopy(ctx, d, 0, dst, 1, intent)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = s.MarkRunning(ctx, id); err != nil {
			t.Fatal(err)
		}
		c, err := s.BeginExternalCopy(ctx, id, "owner")
		if err != nil {
			t.Fatal(err)
		}
		err = s.ReserveExternalCopy(ctx, c, "owner")
		if i < 2 && err != nil {
			t.Fatal(err)
		}
		if i == 2 && !errors.Is(err, ErrCopyBudget) {
			t.Fatal("overcommitted staging", err)
		}
	}
}

func TestExternalCopyDefinitionIdentityAndDeletion(t *testing.T) {
	s, d, dst, intent := copyFixture(t)
	ctx := context.Background()
	definition, err := s.CreateJobDef(ctx, domain.JobDefinition{Name: "external", Kind: domain.JobExternalCopy, Params: map[string]string{"destination_id": fmt.Sprint(dst)}})
	if err != nil {
		t.Fatal(err)
	}
	id, _, err := s.EnqueueExternalCopy(ctx, d, definition, dst, 1, intent)
	if err != nil {
		t.Fatal(err)
	}
	intent.MinimumDays++
	if _, _, err = s.EnqueueExternalCopy(ctx, d, definition, dst, 1, intent); err == nil {
		t.Fatal("different intent reported as satisfied")
	}
	if err = s.DeleteJobDef(ctx, definition); err != nil {
		t.Fatal(err)
	}
	copy, err := s.ExternalCopy(ctx, id)
	if err != nil || copy.DefinitionID != definition || copy.Intent.MinimumDays != 7 {
		t.Fatal("definition edit/deletion changed intent", copy, err)
	}
}

func TestExternalCopyCancelUnstartedRechecksOwnershipAndState(t *testing.T) {
	for _, change := range []string{"", "attempts=1", "reservation=1", "remote_started=1", "capture_receipt='receipt'", "transfer_receipt='receipt'", "phase='capturing'", "cancel_requested=0", "closed=1", "lost_lease"} {
		name := change
		if name == "" {
			name = "untouched"
		}
		t.Run(name, func(t *testing.T) {
			s, device, destination, intent := copyFixture(t)
			ctx := context.Background()
			id, _, err := s.EnqueueExternalCopy(ctx, device, 0, destination, 1, intent)
			if err != nil {
				t.Fatal(err)
			}
			if ok, err := s.AcquireDeviceLock(ctx, device, "owner", time.Hour); err != nil || !ok {
				t.Fatal(ok, err)
			}
			if _, err = s.MarkRunning(ctx, id); err != nil {
				t.Fatal(err)
			}
			if err = s.RequestExternalCopyCancel(ctx, id); err != nil {
				t.Fatal(err)
			}
			if change == "lost_lease" {
				err = s.ReleaseDeviceLock(ctx, device, "owner")
			} else if change != "" {
				_, err = s.db.ExecContext(ctx, "UPDATE external_copies SET "+change+" WHERE run_id=?", id)
			}
			if err != nil {
				t.Fatal(err)
			}
			closed, err := s.CancelUnstartedExternalCopy(ctx, id, "owner")
			if err != nil || closed != (change == "") {
				t.Fatal(closed, err)
			}
			run, err := s.RunByID(ctx, id)
			if err != nil || (closed && run.State != domain.JobCancelled) || (!closed && run.State != domain.JobRunning) {
				t.Fatal("queue and operation cancellation differ", run, err)
			}
		})
	}
}
