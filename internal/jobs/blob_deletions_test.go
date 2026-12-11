package jobs

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/BlackVS/gonetik/internal/blob"
	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/secret"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
)

func TestPruneRetriesBlobFilesAcrossRestart(t *testing.T) {
	root := t.TempDir()
	dbPath := filepath.Join(root, "retry.db")
	st, err := sqlite.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	box, err := secret.New(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	files := filepath.Join(root, "blobs")
	bs, err := blob.New(files, box)
	if err != nil {
		t.Fatal(err)
	}
	e := &Engine{Store: st, Blob: bs, Logger: slog.New(slog.DiscardHandler), Retention: Retention{BinaryDays: 1}}
	ctx := context.Background()
	dev, err := st.CreateDevice(ctx, domain.Device{Name: "fixture", Address: "unused"})
	if err != nil {
		t.Fatal(err)
	}
	// More than one page proves a failed first item does not starve later work.
	var blockedPath string
	for i := 0; i < 102; i++ {
		id := fmt.Sprintf("%032x", i)
		path := filepath.Join(files, id[:2], id+".age")
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			blockedPath = path
			if err := os.Mkdir(path, 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(path, "blocker"), []byte("fixture"), 0600); err != nil {
				t.Fatal(err)
			}
		} else if i != 1 { // One already-missing file must count as successful removal.
			if err := os.WriteFile(path, []byte("deletion fixture; no decryption needed"), 0600); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := st.InsertBinaryBackup(ctx, domain.BinaryBackup{DeviceID: dev, BlobID: id, SHA256: "fixture", Reason: "test"}, "", nil); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := st.PruneBinaryBackups(ctx, time.Now().Add(time.Hour), 0); err != nil {
		t.Fatal(err)
	}
	unrelated := filepath.Join(files, "unrelated.age")
	if err := os.WriteFile(unrelated, []byte("must remain"), 0600); err != nil {
		t.Fatal(err)
	}
	e.Retention.BinaryDays = 0
	e.prune(ctx)
	ids, err := st.PendingBlobDeletions(ctx, "")
	if err != nil || len(ids) != 100 {
		t.Fatalf("disabled cleanup changed pending page: %d, error %v", len(ids), err)
	}
	e.Retention.BinaryDays = 1
	e.prune(ctx) // No new metadata victims; this must still drain pending files.
	ids, err = st.PendingBlobDeletions(ctx, "")
	if err != nil || len(ids) != 1 || ids[0] != fmt.Sprintf("%032x", 0) {
		t.Fatalf("failed file lost or later files starved: %v, error %v", ids, err)
	}
	lastID := fmt.Sprintf("%032x", 101)
	if _, err := os.Stat(filepath.Join(files, lastID[:2], lastID+".age")); !os.IsNotExist(err) {
		t.Fatalf("second page file not removed: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	st, err = sqlite.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	e.Store = st
	if err := os.Remove(filepath.Join(blockedPath, "blocker")); err != nil {
		t.Fatal(err)
	}
	e.prune(ctx)
	ids, err = st.PendingBlobDeletions(ctx, "")
	if err != nil || len(ids) != 0 {
		t.Fatalf("retry did not complete: %v, error %v", ids, err)
	}
	if _, err := os.Stat(blockedPath); !os.IsNotExist(err) {
		t.Fatalf("retried path remains: %v", err)
	}
	if _, err := os.Stat(unrelated); err != nil {
		t.Fatalf("cleanup touched an unrelated file: %v", err)
	}
}
