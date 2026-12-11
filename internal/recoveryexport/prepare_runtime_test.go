package recoveryexport

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"filippo.io/age"
	"github.com/BlackVS/gonetik/internal/blob"
	"github.com/BlackVS/gonetik/internal/secret"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
)

type preparationZeroReader struct{}

func (preparationZeroReader) Read(p []byte) (int, error) { clear(p); return len(p), nil }

func largePreparationArchive(t *testing.T, size int64) (string, *age.X25519Identity, string) {
	t.Helper()
	f := seed(t)
	box, err := secret.LoadOrCreate(filepath.Join(f.dir, "master.key"))
	require(t, err)
	b, err := blob.New(filepath.Join(f.dir, "blobs"), box)
	require(t, err)
	hash := sha256.New()
	_, err = b.Put(f.blobID, io.TeeReader(io.LimitReader(preparationZeroReader{}, size), hash))
	require(t, err)
	digest := hex.EncodeToString(hash.Sum(nil))
	mutate(t, f.dir, `UPDATE binary_backups SET size_bytes=?,sha256=? WHERE id=?`, size, digest, f.binaryID)
	r := open(t, f, DefaultLimits())
	identity := archiveIdentity(t)
	options := archiveOptions(t, identity)
	_, err = r.WriteArchive(context.Background(), Selection{DeviceIDs: []int64{1}, Kinds: []Kind{Binary}}, options)
	require(t, err)
	require(t, r.Close())
	require(t, os.RemoveAll(f.dir))
	return options.OutputPath, identity, digest
}

func TestPrepareArchiveLargeProfile(t *testing.T) {
	if os.Getenv("GONETIK_PREPARE_MEMORY_TEST") != "1" {
		t.Skip("requires the bounded-memory runtime profile")
	}
	const size = 256 << 20
	path, identity, digest := largePreparationArchive(t, size)
	if digest != "a6d72ac7690f53be6ae46ba88506bd97302a093f7108472bd9efc3cefda06484" {
		t.Fatal("independent source hash mismatch")
	}
	runtime.GC()
	s, box, _ := preparationTarget(t)
	input, err := os.Open(path)
	require(t, err)
	defer input.Close()
	result, err := PrepareArchive(context.Background(), s, box, input, identity, DefaultPreparationOptions())
	require(t, err)
	r, err := s.OpenRecoveryStorage(box)
	require(t, err)
	require(t, r.Commit(context.Background(), result.OperationID, 2, result.PreviewDigest))
	collection, err := r.Collection(context.Background(), result.OperationID)
	require(t, err)
	if len(collection.Catalog.Artifacts) != 1 {
		t.Fatal("artifact count")
	}
	hash := sha256.New()
	require(t, r.Read(context.Background(), result.OperationID, collection.Catalog.Artifacts[0].ID, hash, func(password []byte) error {
		if string(password) != hidden {
			t.Fatal("password mismatch")
		}
		return nil
	}))
	if hex.EncodeToString(hash.Sum(nil)) != digest {
		t.Fatal("recovered large payload changed")
	}
	t.Logf("verified %d plaintext bytes with %d retained ciphertext bytes", size, result.EncryptedBytes)
}

func TestPrepareArchiveDiskFullProfile(t *testing.T) {
	parent := os.Getenv("GONETIK_PREPARE_ENOSPC_DIR")
	if parent == "" {
		t.Skip("requires a dedicated 2 MiB tmpfs")
	}
	path, identity, _ := largePreparationArchive(t, 4<<20)
	dir, err := os.MkdirTemp(parent, "preparation-space-")
	require(t, err)
	defer os.RemoveAll(dir)
	s, err := sqlite.Open(filepath.Join(dir, "gonetik.db"))
	require(t, err)
	defer s.Close()
	box, err := secret.New(make([]byte, 32))
	require(t, err)
	input, err := os.Open(path)
	require(t, err)
	defer input.Close()
	result, err := PrepareArchive(context.Background(), s, box, input, identity, DefaultPreparationOptions())
	if err == nil {
		t.Fatal("full filesystem accepted payload")
	}
	assertPreparationCleaned(t, s, result)
	t.Log("full destination filesystem left a failed operation with acknowledged cleanup and no retained payload")
}
