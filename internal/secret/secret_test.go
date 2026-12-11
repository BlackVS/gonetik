package secret

import (
	"bytes"
	"path/filepath"
	"testing"
)

func TestSealOpenRoundTrip(t *testing.T) {
	box, err := LoadOrCreate(filepath.Join(t.TempDir(), "master.key"))
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := box.Seal([]byte("s3cret"), []byte("credential:1"))
	if err != nil {
		t.Fatal(err)
	}
	got, err := box.Open(sealed, []byte("credential:1"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, []byte("s3cret")) {
		t.Fatalf("round trip: got %q", got)
	}
	// Wrong AAD must fail: ciphertexts are bound to their row.
	if _, err := box.Open(sealed, []byte("credential:2")); err == nil {
		t.Fatal("open with wrong AAD succeeded")
	}
}

// TestCredentialAADBindsToRowID is a regression test: credential ciphertexts
// must be bound to their immutable row id, not something that could move
// between rows, so a ciphertext copied into a different row can't decrypt.
func TestCredentialAADBindsToRowID(t *testing.T) {
	box, err := LoadOrCreate(filepath.Join(t.TempDir(), "master.key"))
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := box.Seal([]byte("s3cret"), CredentialAAD(1))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := box.Open(sealed, CredentialAAD(1)); err != nil {
		t.Fatalf("open with the matching credential id failed: %v", err)
	}
	if _, err := box.Open(sealed, CredentialAAD(2)); err == nil {
		t.Fatal("open with a different credential id succeeded; ciphertext should be bound to its row id")
	}
}

func TestKeyPersists(t *testing.T) {
	path := filepath.Join(t.TempDir(), "master.key")
	b1, err := LoadOrCreate(path)
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := b1.Seal([]byte("x"), nil)
	if err != nil {
		t.Fatal(err)
	}
	b2, err := LoadOrCreate(path) // second load reads the same key
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b2.Open(sealed, nil); err != nil {
		t.Fatalf("reloaded key cannot open: %v", err)
	}
}
