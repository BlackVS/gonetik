package jobs

import (
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/BlackVS/gonetik/internal/blob"
	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/retention"
	"github.com/BlackVS/gonetik/internal/secret"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
)

func TestDeleteBackupWaitsForDeviceAndQueuesCleanup(t *testing.T) {
	st, err := sqlite.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	dev, err := st.CreateDevice(ctx, domain.Device{Name: "router", Address: "fixture"})
	if err != nil {
		t.Fatal(err)
	}
	id, err := st.InsertBinaryBackup(ctx, domain.BinaryBackup{DeviceID: dev, BlobID: "fixture"}, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	e := New(st, nil, nil, slog.New(slog.DiscardHandler), 1)
	if ok, err := st.AcquireDeviceLock(ctx, dev, "other", time.Minute); err != nil || !ok {
		t.Fatal(err)
	}
	deadline, cancel := context.WithTimeout(ctx, 20*time.Millisecond)
	defer cancel()
	if _, err = e.DeleteBackup(deadline, dev, id, retention.Binary, deletionIdentity(t, st, dev, id), "admin"); err == nil {
		t.Fatal("deleted during another operation")
	}
	if _, _, _, err = st.GetBinaryBackup(ctx, id); err != nil {
		t.Fatal("busy backup disappeared")
	}
	if err = st.ReleaseDeviceLock(ctx, dev, "other"); err != nil {
		t.Fatal(err)
	}
	pending, err := e.DeleteBackup(ctx, dev, id, retention.Binary, deletionIdentity(t, st, dev, id), "admin")
	if err != nil || !pending {
		t.Fatalf("pending=%v err=%v", pending, err)
	}
	ids, err := st.PendingBlobDeletions(ctx, "")
	if err != nil || len(ids) != 1 {
		t.Fatalf("cleanup=%v err=%v", ids, err)
	}
}

func TestDeleteBackupFileCleanupRetry(t *testing.T) {
	root := t.TempDir()
	st, err := sqlite.Open(filepath.Join(root, "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	box, err := secret.New(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	bs, err := blob.New(filepath.Join(root, "blobs"), box)
	if err != nil {
		t.Fatal(err)
	}
	e := New(st, nil, nil, slog.New(slog.DiscardHandler), 1)
	e.Blob = bs
	ctx := context.Background()
	dev, err := st.CreateDevice(ctx, domain.Device{Name: "router", Address: "fixture"})
	if err != nil {
		t.Fatal(err)
	}
	blobID := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	path := filepath.Join(root, "blobs", "aa", blobID+".age")
	if err = os.MkdirAll(path, 0700); err != nil {
		t.Fatal(err)
	}
	child := filepath.Join(path, "blocked")
	if err = os.WriteFile(child, []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	id, err := st.InsertBinaryBackup(ctx, domain.BinaryBackup{DeviceID: dev, BlobID: blobID}, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	pending, err := e.DeleteBackup(ctx, dev, id, retention.Binary, deletionIdentity(t, st, dev, id), "admin")
	if err != nil || !pending {
		t.Fatalf("cleanup failure pending=%v err=%v", pending, err)
	}
	if _, _, _, err = st.GetBinaryBackup(ctx, id); err == nil {
		t.Fatal("metadata survived deletion")
	}
	if err = os.Remove(child); err != nil {
		t.Fatal(err)
	}
	// The scheduler must retry manual cleanup even when automatic binary
	// pruning is disabled, without draining old retention-only intents.
	retainedBlob := "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	retainedPath := filepath.Join(root, "blobs", "bb", retainedBlob+".age")
	if err = os.MkdirAll(filepath.Dir(retainedPath), 0700); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(retainedPath, []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = st.InsertBinaryBackup(ctx, domain.BinaryBackup{DeviceID: dev, BlobID: retainedBlob}, "", nil); err != nil {
		t.Fatal(err)
	}
	if _, err = st.PruneBinaryBackups(ctx, time.Now().Add(time.Hour), 0); err != nil {
		t.Fatal(err)
	}
	e.Retention.BinaryDays = 0
	e.prune(ctx)
	if _, err = os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("cleanup not retried: %v", err)
	}
	ids, err := st.PendingBlobDeletions(ctx, "")
	if err != nil || len(ids) != 1 || ids[0] != retainedBlob {
		t.Fatalf("queue=%v err=%v", ids, err)
	}
	if _, err = os.Stat(retainedPath); err != nil {
		t.Fatalf("retention-only file removed: %v", err)
	}
}

func deletionIdentity(t *testing.T, st *sqlite.Store, device, id int64) string {
	t.Helper()
	info, err := st.BackupForDeletion(context.Background(), device, id, retention.Binary)
	if err != nil {
		t.Fatal(err)
	}
	return info.Identity
}
