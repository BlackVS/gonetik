package jobs

import (
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/BlackVS/gonetik/internal/blob"
	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/retention"
	"github.com/BlackVS/gonetik/internal/secret"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
)

func changeMaintenanceForTest(t *testing.T, e *Engine, path string, held bool) {
	t.Helper()
	if err := e.Store.Close(); err != nil {
		t.Fatal(err)
	}
	s, err := sqlite.OpenForMaintenance(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.SetMaintenanceHold(context.Background(), held, "fixture"); err != nil {
		t.Fatal(err)
	}
	s.Close()
	e.Store, err = sqlite.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if e.ExternalCopies != nil {
		enableStorageHealth(e)
	}
	t.Cleanup(func() { e.Store.Close() })
}

func TestMaintenanceHoldPreservesRetentionAndBlobs(t *testing.T) {
	for _, mode := range []string{"legacy", "calendar"} {
		t.Run(mode, func(t *testing.T) {
			ctx := context.Background()
			root := t.TempDir()
			path := filepath.Join(root, "gonetik.db")
			s, err := sqlite.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			box, err := secret.New(make([]byte, 32))
			if err != nil {
				t.Fatal(err)
			}
			bs, err := blob.New(filepath.Join(root, "blobs"), box)
			if err != nil {
				t.Fatal(err)
			}
			e := &Engine{Store: s, Blob: bs, Logger: slog.New(slog.DiscardHandler), Retention: Retention{BinaryDays: 1, AuditDays: 1, UnchangedDays: -1, ChangedDays: -1}}
			t.Cleanup(func() { e.Store.Close() })
			dev, err := s.CreateDevice(ctx, domain.Device{Name: "fixture", Address: "unused"})
			if err != nil {
				t.Fatal(err)
			}
			id := "0123456789abcdef0123456789abcdef"
			for range 2 {
				if _, err = s.InsertSnapshot(ctx, domain.ConfigSnapshot{DeviceID: dev, SHA256: "fixture", Reason: "manual"}, []byte("raw"), []byte("canon")); err != nil {
					t.Fatal(err)
				}
			}
			file := filepath.Join(root, "blobs", id[:2], id+".age")
			if err = os.MkdirAll(filepath.Dir(file), 0700); err != nil {
				t.Fatal(err)
			}
			if err = os.WriteFile(file, []byte("pending ciphertext"), 0600); err != nil {
				t.Fatal(err)
			}
			if _, err = s.InsertBinaryBackup(ctx, domain.BinaryBackup{DeviceID: dev, BlobID: id, SHA256: "fixture", Reason: "test"}, "", nil); err != nil {
				t.Fatal(err)
			}
			if _, err = s.PruneBinaryBackups(ctx, time.Now().Add(time.Hour), 0); err != nil {
				t.Fatal(err)
			}
			if mode == "calendar" {
				if _, err = s.SaveRetentionDraft(ctx, retention.Policy{KeepLast: 1, Timezone: "UTC"}, 0, "fixture"); err != nil {
					t.Fatal(err)
				}
				if _, err = s.SelectRetentionDraft(ctx, 1, 0, "fixture"); err != nil {
					t.Fatal(err)
				}
			}
			before, err := s.GetRetentionSelection(ctx)
			if err != nil {
				t.Fatal(err)
			}
			changeMaintenanceForTest(t, e, path, true)
			e.prune(ctx)
			snapshots, err := e.Store.ListSnapshots(ctx, dev, 10)
			if err != nil || len(snapshots) != 2 {
				t.Fatal("held snapshots pruned", snapshots, err)
			}
			if _, err = os.Stat(file); err != nil {
				t.Fatal("held file deleted", err)
			}
			pending, err := e.Store.PendingBlobDeletions(ctx, "")
			if err != nil || len(pending) != 1 {
				t.Fatal(pending, err)
			}
			after, err := e.Store.GetRetentionSelection(ctx)
			if err != nil || !reflect.DeepEqual(before, after) {
				t.Fatal("policy changed", err)
			}
			changeMaintenanceForTest(t, e, path, false)
			e.prune(ctx)
			snapshots, err = e.Store.ListSnapshots(ctx, dev, 10)
			if err != nil || len(snapshots) != 1 {
				t.Fatal("resumed snapshots not pruned", snapshots, err)
			}
			if _, err = os.Stat(file); !os.IsNotExist(err) {
				t.Fatal("resumed cleanup did not drain", err)
			}
			// A database read failure must stop maintenance before filesystem effects.
			e.Store.Close()
			if e.automaticMaintenanceAllowed(ctx) {
				t.Fatal("read failure allowed maintenance")
			}
		})
	}
}
