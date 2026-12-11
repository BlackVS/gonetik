package jobs

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/BlackVS/gonetik/internal/blob"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
)

func TestRotateRecoveryRefusesUnownedOrMissingStorage(t *testing.T) {
	for _, kind := range []string{"unowned", "missing"} {
		t.Run(kind, func(t *testing.T) {
			f := newRotateFixture(t)
			originalKey, err := os.ReadFile(f.masterKeyPath)
			if err != nil {
				t.Fatal(err)
			}
			r, err := f.st.OpenRecoveryStorage(f.oldBox)
			if err != nil {
				t.Fatal(err)
			}
			ctx, release, err := f.st.AcquireRecovery(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			id, err := f.st.CreateRecoveryOperation(ctx)
			if err != nil {
				t.Fatal(err)
			}
			data := []byte("ownership fixture")
			hash := sha256.Sum256(data)
			file, err := r.Stage(ctx, id, 1, bytes.NewReader(data), int64(len(data)), hex.EncodeToString(hash[:]))
			if err != nil {
				t.Fatal(err)
			}
			device, _ := blob.NewID()
			artifact, _ := blob.NewID()
			catalog := sqlite.RecoveryCatalog{Format: 1, Devices: []sqlite.RecoveryDevice{{ID: device, OriginalID: 1, InstanceID: strings.Repeat("a", 32)}}, Artifacts: []sqlite.RecoveryArtifact{{ID: artifact, DeviceID: device, Member: "devices/1/plain-1.rsc", Kind: "plain", OriginalID: 1, BlobID: file.BlobID, Bytes: file.Bytes, SHA256: file.SHA256}}, Sources: []sqlite.RecoverySource{{Kind: "local"}}}
			preview, err := r.Prepare(ctx, id, 1, sqlite.RecoveryPreparation{ArchiveDigest: strings.Repeat("b", 64), ArchiveBytes: 1000}, catalog, nil)
			if err != nil {
				t.Fatal(err)
			}
			if kind == "missing" {
				if err := r.Commit(ctx, id, 2, preview); err != nil {
					t.Fatal(err)
				}
			}
			release()
			if kind == "unowned" {
				cipher, err := os.ReadFile(filepath.Join(f.st.RecoveryBlobDir(), file.BlobID[:2], file.BlobID+".age"))
				if err != nil {
					t.Fatal(err)
				}
				unknown, _ := blob.NewID()
				shard := filepath.Join(f.st.RecoveryBlobDir(), unknown[:2])
				if err := os.MkdirAll(shard, 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(shard, unknown+".age"), cipher, 0600); err != nil {
					t.Fatal(err)
				}
			} else {
				if err := os.RemoveAll(f.st.RecoveryBlobDir()); err != nil {
					t.Fatal(err)
				}
			}
			err = RotateMasterKey(context.Background(), f.st, f.blobDir, f.masterKeyPath, slog.New(slog.DiscardHandler))
			if !errors.Is(err, sqlite.ErrRecoveryIntegrity) {
				t.Fatal("unsafe rotation accepted", err)
			}
			key, err := os.ReadFile(f.masterKeyPath)
			if err != nil || !bytes.Equal(key, originalKey) {
				t.Fatal("active key changed", err)
			}
			pending, err := os.ReadFile(f.masterKeyPath + ".rotating")
			if err != nil || len(pending) != 32 {
				t.Fatal("in-progress key lost", err)
			}
			op, err := f.st.RecoveryOperation(context.Background(), id)
			if err != nil {
				t.Fatal(err)
			}
			want := "prepared"
			if kind == "missing" {
				want = "committed"
			}
			if op.State != want {
				t.Fatal("retained operation changed", op.State)
			}
		})
	}
}
