package sqlite

import (
	"bytes"
	"context"
	"errors"
	"path/filepath"
	"testing"

	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/secret"
)

func TestBinaryPublicationIsAtomic(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "gonetik.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	reader, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	ctx := context.Background()
	dev, err := s.CreateDevice(ctx, domain.Device{Name: "test", Address: "fixture"})
	if err != nil {
		t.Fatal(err)
	}
	ctx, release, err := s.AcquireArtifacts(ctx, true)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	const blobID = "12345678901234567890123456789012"
	if err := s.ReserveBinaryBlob(ctx, blobID); err != nil {
		t.Fatal(err)
	}
	b := domain.BinaryBackup{DeviceID: dev, BlobID: blobID, Reason: "manual"}
	box, err := secret.New(bytes.Repeat([]byte{1}, 32))
	if err != nil {
		t.Fatal(err)
	}
	id, err := s.PublishBinaryBackup(ctx, b, func(id int64) ([]byte, error) {
		rows, err := reader.ListBinaryBackups(context.Background(), dev, 10)
		if err != nil {
			t.Fatal(err)
		}
		if len(rows) != 0 {
			t.Fatal("passwordless publication was visible")
		}
		return box.Seal([]byte("exact-password"), secret.BinaryBackupPasswordAAD(id))
	})
	if err != nil {
		t.Fatal(err)
	}
	_, ref, sealed, err := reader.GetBinaryBackup(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	password, err := secret.ResolveBinaryBackupPassword(box, id, dev, ref, sealed)
	if err != nil || password != "exact-password" {
		t.Fatal("wrong ID-bound password", err)
	}
	deleted, err := s.DeletePrunedBlob(ctx, blobID, func(string) error { t.Fatal("published blob was removed"); return nil })
	if err != nil || deleted {
		t.Fatal("publication left an actionable cleanup intent", err)
	}
}

func TestBinaryPublicationFailureRetainsCleanup(t *testing.T) {
	for _, stage := range []string{"seal", "password-update", "cleanup-intent"} {
		t.Run(stage, func(t *testing.T) {
			s := openTest(t)
			ctx := context.Background()
			dev, err := s.CreateDevice(ctx, domain.Device{Name: "test", Address: "fixture"})
			if err != nil {
				t.Fatal(err)
			}
			ctx, release, err := s.AcquireArtifacts(ctx, true)
			if err != nil {
				t.Fatal(err)
			}
			defer release()
			const blobID = "abcdefabcdefabcdefabcdefabcdefab"
			if err := s.ReserveBinaryBlob(ctx, blobID); err != nil {
				t.Fatal(err)
			}
			if stage == "password-update" {
				_, err = s.db.Exec(`CREATE TRIGGER fail_password BEFORE UPDATE OF password_sealed ON binary_backups BEGIN SELECT RAISE(ABORT,'test'); END`)
			}
			if stage == "cleanup-intent" {
				_, err = s.db.Exec(`CREATE TRIGGER fail_intent BEFORE DELETE ON binary_blob_deletions BEGIN SELECT RAISE(ABORT,'test'); END`)
			}
			if err != nil {
				t.Fatal(err)
			}
			_, err = s.PublishBinaryBackup(ctx, domain.BinaryBackup{DeviceID: dev, BlobID: blobID, Reason: "manual"}, func(int64) ([]byte, error) {
				if stage == "seal" {
					return nil, errors.New("secret-error")
				}
				return []byte("sealed"), nil
			})
			if err == nil {
				t.Fatal("publication unexpectedly succeeded")
			}
			rows, err := s.ListBinaryBackups(ctx, dev, 10)
			if err != nil || len(rows) != 0 {
				t.Fatal("partial row survived", err)
			}
			if stage == "cleanup-intent" {
				if _, err = s.db.Exec(`DROP TRIGGER fail_intent`); err != nil {
					t.Fatal(err)
				}
			}
			called := false
			deleted, err := s.DeletePrunedBlob(ctx, blobID, func(string) error { called = true; return nil })
			if err != nil || !deleted || !called {
				t.Fatal("failed publication lost cleanup intent", err)
			}
		})
	}
}
