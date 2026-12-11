package sqlite

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/retention"
)

func TestArtifactGuardFencesDestructivePaths(t *testing.T) {
	path := filepath.Join(t.TempDir(), "gonetik.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	peer, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	dev, err := s.CreateDevice(context.Background(), domain.Device{Name: "fixture", Address: "fixture"})
	if err != nil {
		t.Fatal(err)
	}
	_, release, err := s.AcquireArtifacts(context.Background(), false)
	if err != nil {
		t.Fatal(err)
	}
	operations := map[string]func(context.Context) error{
		"device": func(ctx context.Context) error { return peer.DeleteDevice(ctx, dev) },
		"binary": func(ctx context.Context) error { return peer.DeleteBinaryBackup(ctx, 1) },
		"manual": func(ctx context.Context) error {
			_, err := peer.DeleteBackupArtifact(ctx, dev, 1, retention.Binary, "expected", "operator")
			return err
		},
		"retention": func(ctx context.Context) error { _, err := peer.PruneBinaryBackups(ctx, time.Now(), 0); return err },
		"calendar":  func(ctx context.Context) error { _, err := peer.PruneCalendarRetention(ctx, 1); return err },
		"file": func(ctx context.Context) error {
			_, err := peer.DeletePrunedBlob(ctx, "id", func(string) error { t.Fatal("file removed under pin preparation"); return nil })
			return err
		},
		"certificate": func(ctx context.Context) error { return peer.reconcileCertificateArtifactOffline(ctx, "invalid", nil) },
	}
	for name, op := range operations {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
			defer cancel()
			if err := op(ctx); !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("operation bypassed guard: %v", err)
			}
		})
	}
	release()
	if err := peer.DeleteDevice(context.Background(), dev); err != nil {
		t.Fatal("guard did not release", err)
	}
}

func TestArtifactContextCannotUpgradeOrOutliveRelease(t *testing.T) {
	s := openTest(t)
	ctx, release, err := s.AcquireArtifacts(context.Background(), false)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.AcquireArtifacts(ctx, true); err == nil {
		t.Fatal("lock upgrade admitted")
	}
	release()
	if _, _, err := s.AcquireArtifacts(ctx, false); err == nil {
		t.Fatal("released context admitted")
	}
}
