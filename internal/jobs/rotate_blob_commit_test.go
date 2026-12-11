package jobs

import (
	"bytes"
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"testing"

	"github.com/BlackVS/gonetik/internal/blob"
	"github.com/BlackVS/gonetik/internal/secret"
)

func TestRotateResumeCheckpointsAlreadyEncryptedBlob(t *testing.T) {
	f := newRotateFixture(t)
	oldKey, err := os.ReadFile(f.masterKeyPath)
	if err != nil {
		t.Fatal(err)
	}
	newKey := bytes.Repeat([]byte{0x43}, 32)
	if err := os.WriteFile(f.masterKeyPath+".rotating", newKey, 0o600); err != nil {
		t.Fatal(err)
	}
	box, err := secret.New(newKey)
	if err != nil {
		t.Fatal(err)
	}
	s, err := blob.New(f.blobDir, box)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Put(f.blobID, bytes.NewReader(f.blobPlain)); err != nil {
		t.Fatal(err)
	}
	// A readable new-key blob can also be left by a failed post-rename
	// checkpoint. Readability alone cannot prove its last commit succeeded.
	// Prevent the required recommit with a real filesystem error.
	temp := filepath.Join(f.blobDir, f.blobID[:2], f.blobID+".age.tmp")
	if err := os.Mkdir(temp, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := RotateMasterKey(context.Background(), f.st, f.blobDir, f.masterKeyPath, slog.New(slog.DiscardHandler)); err == nil {
		t.Fatal("rotation activated key without checkpointing already-encrypted blob")
	}
	active, err := os.ReadFile(f.masterKeyPath)
	if err != nil || !bytes.Equal(active, oldKey) {
		t.Fatal("failed recommit changed active key", err)
	}
	rotating, err := os.ReadFile(f.masterKeyPath + ".rotating")
	if err != nil || !bytes.Equal(rotating, newKey) {
		t.Fatal("failed recommit lost rotating key", err)
	}
	if err := os.Remove(temp); err != nil {
		t.Fatal(err)
	}
	if err := RotateMasterKey(context.Background(), f.st, f.blobDir, f.masterKeyPath, slog.New(slog.DiscardHandler)); err != nil {
		t.Fatal(err)
	}
	f.verify(t)
}
