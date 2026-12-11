package blob

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/BlackVS/gonetik/internal/secret"
)

func newStore(t *testing.T) *Store {
	t.Helper()
	box, err := secret.LoadOrCreate(filepath.Join(t.TempDir(), "master.key"))
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(filepath.Join(t.TempDir(), "blobs"), box)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestBlobRoundTrip(t *testing.T) {
	s := newStore(t)
	id, err := NewID()
	if err != nil {
		t.Fatal(err)
	}
	payload := bytes.Repeat([]byte("router-backup-bytes\x00\x01"), 500)

	n, err := s.Put(id, bytes.NewReader(payload))
	if err != nil {
		t.Fatal(err)
	}
	if n != int64(len(payload)) {
		t.Fatalf("put wrote %d, want %d", n, len(payload))
	}

	var out bytes.Buffer
	if err := s.Get(id, &out); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(out.Bytes(), payload) {
		t.Fatal("round-trip payload mismatch")
	}

	// The on-disk blob must not contain the plaintext (it is age-encrypted).
	raw, err := os.ReadFile(s.path(id))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte("router-backup-bytes")) {
		t.Fatal("plaintext found in encrypted blob on disk")
	}

	if err := s.Delete(id); err != nil {
		t.Fatal(err)
	}
	if err := s.Get(id, &bytes.Buffer{}); err == nil {
		t.Fatal("get after delete should fail")
	}
}

func TestList(t *testing.T) {
	s := newStore(t)
	if ids, err := s.List(); err != nil || len(ids) != 0 {
		t.Fatalf("empty store: ids=%v err=%v", ids, err)
	}

	want := map[string]bool{}
	for range 5 {
		id, err := NewID()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.Put(id, bytes.NewReader([]byte("data"))); err != nil {
			t.Fatal(err)
		}
		want[id] = true
	}

	got, err := s.List()
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != len(want) {
		t.Fatalf("List returned %d ids, want %d: %v", len(got), len(want), got)
	}
	for _, id := range got {
		if !want[id] {
			t.Fatalf("List returned unexpected id %q", id)
		}
		delete(want, id)
	}
	if len(want) != 0 {
		t.Fatalf("List missed ids: %v", want)
	}
}

// TestPutOverwriteIsAtomic is a regression test for master-key rotation's
// rewrite-in-place: Put used to O_TRUNC the destination directly, so a crash
// mid-write destroyed the only copy. Overwriting must go through a temp file
// (no .tmp left behind on success), and a stray temp from a crashed write
// must be invisible to List.
func TestPutOverwriteIsAtomic(t *testing.T) {
	s := newStore(t)
	id, err := NewID()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Put(id, bytes.NewReader([]byte("first version"))); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Put(id, bytes.NewReader([]byte("second version"))); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := s.Get(id, &out); err != nil {
		t.Fatal(err)
	}
	if out.String() != "second version" {
		t.Fatalf("got %q after overwrite", out.String())
	}
	if _, err := os.Stat(s.path(id) + ".tmp"); !os.IsNotExist(err) {
		t.Fatalf("temp file left behind after a successful Put: %v", err)
	}

	// A stray temp file (crashed write) must not surface as a blob id.
	if err := os.WriteFile(s.path(id)+".tmp", []byte("torn"), 0o600); err != nil {
		t.Fatal(err)
	}
	ids, err := s.List()
	if err != nil {
		t.Fatal(err)
	}
	for _, got := range ids {
		if got != id {
			t.Fatalf("List surfaced unexpected id %q", got)
		}
	}
	if len(ids) != 1 {
		t.Fatalf("List returned %d ids, want 1", len(ids))
	}
}

func TestWrongMasterKeyCannotDecrypt(t *testing.T) {
	dir := t.TempDir()
	box1, _ := secret.LoadOrCreate(filepath.Join(dir, "k1"))
	box2, _ := secret.LoadOrCreate(filepath.Join(dir, "k2"))
	blobDir := filepath.Join(dir, "blobs")

	s1, _ := New(blobDir, box1)
	id, _ := NewID()
	if _, err := s1.Put(id, bytes.NewReader([]byte("secret config"))); err != nil {
		t.Fatal(err)
	}
	// A store built from a different master key must not read the blob.
	s2, _ := New(blobDir, box2)
	if err := s2.Get(id, &bytes.Buffer{}); err == nil {
		t.Fatal("blob decrypted under the wrong master key")
	}
}

func TestDeleteRemovesInterruptedPublication(t *testing.T) {
	s := newStore(t)
	id := "abcdefabcdefabcdefabcdefabcdefab"
	path := s.path(id)
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{path, path + ".tmp"} {
		if err := os.WriteFile(name, []byte("interrupted ciphertext"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Delete(id); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{path, path + ".tmp"} {
		if _, err := os.Stat(name); !os.IsNotExist(err) {
			t.Fatal("reserved file remains", err)
		}
	}
	if err := s.Delete(id); err != nil {
		t.Fatal("cleanup retry failed", err)
	}
}
