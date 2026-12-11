//go:build !windows

package blob

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestBlobDirectorySyncFailureIsReturned(t *testing.T) {
	dir := t.TempDir()
	temp, dst := filepath.Join(dir, "temp"), filepath.Join(dir, "final")
	if err := os.WriteFile(temp, []byte("complete ciphertext"), 0o600); err != nil {
		t.Fatal(err)
	}
	failure := errors.New("directory sync failed")
	err := commitBlobWithSync(temp, dst, func(path string) error {
		if path != dir {
			t.Fatalf("synced %q, want %q", path, dir)
		}
		if _, err := os.Stat(temp); !os.IsNotExist(err) {
			t.Fatal("directory sync ran before rename")
		}
		if b, err := os.ReadFile(dst); err != nil || string(b) != "complete ciphertext" {
			t.Fatal("destination unavailable before directory sync", err)
		}
		return failure
	})
	if !errors.Is(err, failure) {
		t.Fatalf("sync failure lost: %v", err)
	}
}

func TestBlobRenameFailureDoesNotSync(t *testing.T) {
	dir := t.TempDir()
	err := commitBlobWithSync(filepath.Join(dir, "missing"), filepath.Join(dir, "final"), func(string) error {
		t.Fatal("sync ran after failed rename")
		return nil
	})
	if err == nil {
		t.Fatal("missing temporary file was accepted")
	}
}
