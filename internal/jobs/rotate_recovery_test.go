package jobs

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/BlackVS/gonetik/internal/blob"
	"github.com/BlackVS/gonetik/internal/secret"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
)

func TestRotateRecoveryPreparedCommittedAndAbandoned(t *testing.T) {
	dir := t.TempDir()
	key := filepath.Join(dir, "master.key")
	db := filepath.Join(dir, "gonetik.db")
	oldBox, err := secret.LoadOrCreate(key)
	if err != nil {
		t.Fatal(err)
	}
	s, err := sqlite.Open(db)
	if err != nil {
		t.Fatal(err)
	}
	r, err := s.OpenRecoveryStorage(oldBox)
	if err != nil {
		t.Fatal(err)
	}
	ctx, release, err := s.AcquireRecovery(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	type pending struct{ id, artifact, preview string }
	var retained []pending
	var abandoned string
	for i := range 3 {
		id, err := s.CreateRecoveryOperation(ctx)
		if err != nil {
			t.Fatal(err)
		}
		data := []byte("rotation recovery fixture")
		h := sha256.Sum256(data)
		file, err := r.Stage(ctx, id, 1, bytes.NewReader(data), int64(len(data)), hex.EncodeToString(h[:]))
		if err != nil {
			t.Fatal(err)
		}
		if i == 2 {
			abandoned = id
			continue
		}
		device, _ := blob.NewID()
		artifact, _ := blob.NewID()
		c := sqlite.RecoveryCatalog{Format: 1, Devices: []sqlite.RecoveryDevice{{ID: device, OriginalID: 1, InstanceID: strings.Repeat("a", 32)}}, Artifacts: []sqlite.RecoveryArtifact{{ID: artifact, DeviceID: device, Member: "devices/1/binary.backup", Kind: "binary", OriginalID: 1, BlobID: file.BlobID, Bytes: file.Bytes, SHA256: file.SHA256}}, Sources: []sqlite.RecoverySource{{Kind: "local"}}}
		archive := strings.Repeat("b", 64)
		if i == 1 {
			archive = strings.Repeat("c", 64)
		}
		preview, err := r.Prepare(ctx, id, 1, sqlite.RecoveryPreparation{ArchiveDigest: archive, ArchiveBytes: 1000}, c, map[string][]byte{artifact: []byte("synthetic-password")})
		if err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			if err := r.Commit(ctx, id, 2, preview); err != nil {
				t.Fatal(err)
			}
		}
		retained = append(retained, pending{id, artifact, preview})
	}
	release()
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = sqlite.OpenForRotation(context.Background(), db)
	if err != nil {
		t.Fatal(err)
	}
	// Fail after secrets have moved by corrupting one retained ciphertext. Both
	// keys must survive, and a new process must resume the mixed-key state.
	// Choose a retained file explicitly, excluding the abandoned reservation.
	rctx, done, err := s.AcquireRecovery(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	files, err := s.RecoveryFiles(rctx, retained[0].id, "", 100)
	done()
	if err != nil {
		t.Fatal(err)
	}
	corrupt := filepath.Join(s.RecoveryBlobDir(), files[0].BlobID[:2], files[0].BlobID+".age")
	original, err := os.ReadFile(corrupt)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(corrupt, original[:len(original)-1], 0600); err != nil {
		t.Fatal(err)
	}
	logger := slog.New(slog.DiscardHandler)
	if err := RotateMasterKey(context.Background(), s, filepath.Join(dir, "blobs"), key, logger); err == nil {
		t.Fatal("corruption activated key")
	}
	if _, err := os.Stat(key + ".rotating"); err != nil {
		t.Fatal("in-progress key lost", err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(corrupt, original, 0600); err != nil {
		t.Fatal(err)
	}
	s, err = sqlite.OpenForRotation(context.Background(), db)
	if err != nil {
		t.Fatal(err)
	}
	if err := RotateMasterKey(context.Background(), s, filepath.Join(dir, "blobs"), key, logger); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = sqlite.Open(db)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	newBox, err := secret.LoadOrCreate(key)
	if err != nil {
		t.Fatal(err)
	}
	r, err = s.OpenRecoveryStorage(newBox)
	if err != nil {
		t.Fatal(err)
	}
	for i, p := range retained {
		if i == 1 {
			if err := r.Commit(context.Background(), p.id, 2, p.preview); err != nil {
				t.Fatal("prepared preview did not survive", err)
			}
		}
		var data bytes.Buffer
		if err := r.Read(context.Background(), p.id, p.artifact, &data, func(password []byte) error {
			if string(password) != "synthetic-password" {
				t.Fatal("rotated password changed")
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if data.String() != "rotation recovery fixture" {
			t.Fatal("rotated payload changed")
		}
	}
	op, err := s.RecoveryOperation(context.Background(), abandoned)
	if err != nil || op.State != "failed" {
		t.Fatal("abandoned preparation was not reconciled", err)
	}
}

type recoveryZeroReader struct{}

func (recoveryZeroReader) Read(p []byte) (int, error) { clear(p); return len(p), nil }

// Run this opt-in regression under the documented 1 GiB container limit. The
// generated payload and verification hash use bounded buffers at every stage.
func TestRotateRecoveryLargePayload(t *testing.T) {
	if os.Getenv("GONETIK_RECOVERY_MEMORY_TEST") != "1" {
		t.Skip("requires the bounded-memory runtime profile")
	}
	dir := t.TempDir()
	key := filepath.Join(dir, "master.key")
	box, err := secret.LoadOrCreate(key)
	if err != nil {
		t.Fatal(err)
	}
	s, err := sqlite.OpenForRotation(context.Background(), filepath.Join(dir, "gonetik.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	r, err := s.OpenRecoveryStorage(box)
	if err != nil {
		t.Fatal(err)
	}
	ctx, release, err := s.AcquireRecovery(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	id, err := s.CreateRecoveryOperation(ctx)
	if err != nil {
		t.Fatal(err)
	}
	const size = 256 << 20
	// SHA-256 of 256 MiB of zero bytes, independently checked in the prior
	// runtime qualification. Keep this constant independent of this generator.
	const digest = "a6d72ac7690f53be6ae46ba88506bd97302a093f7108472bd9efc3cefda06484"
	f, err := r.Stage(ctx, id, 1, io.LimitReader(recoveryZeroReader{}, size), size, digest)
	if err != nil {
		t.Fatal(err)
	}
	device, _ := blob.NewID()
	artifact, _ := blob.NewID()
	c := sqlite.RecoveryCatalog{Format: 1, Devices: []sqlite.RecoveryDevice{{ID: device, OriginalID: 1, InstanceID: strings.Repeat("a", 32)}}, Artifacts: []sqlite.RecoveryArtifact{{ID: artifact, DeviceID: device, Member: "devices/1/binary.backup", Kind: "binary", OriginalID: 1, BlobID: f.BlobID, Bytes: size, SHA256: digest}}, Sources: []sqlite.RecoverySource{{Kind: "local"}}}
	preview, err := r.Prepare(ctx, id, 1, sqlite.RecoveryPreparation{ArchiveDigest: strings.Repeat("b", 64), ArchiveBytes: size + 1024}, c, map[string][]byte{artifact: []byte("synthetic-password")})
	if err != nil {
		t.Fatal(err)
	}
	release()
	if err := RotateMasterKey(context.Background(), s, filepath.Join(dir, "blobs"), key, slog.New(slog.DiscardHandler)); err != nil {
		t.Fatal(err)
	}
	newBox, err := secret.LoadOrCreate(key)
	if err != nil {
		t.Fatal(err)
	}
	r, err = s.OpenRecoveryStorage(newBox)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Commit(context.Background(), id, 2, preview); err != nil {
		t.Fatal(err)
	}
	hash := sha256.New()
	if err := r.Read(context.Background(), id, artifact, hash, nil); err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(hash.Sum(nil)) != digest {
		t.Fatal("independent digest mismatch")
	}
}
