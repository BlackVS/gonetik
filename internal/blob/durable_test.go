package blob

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/BlackVS/gonetik/internal/secret"
)

type brokenReader struct{}

func (brokenReader) Read([]byte) (int, error) { return 0, errors.New("input failed") }

func TestBlobFailedReplacementPreservesCiphertext(t *testing.T) {
	for _, afterRename := range []bool{false, true} {
		t.Run(map[bool]string{false: "before-replacement", true: "after-replacement"}[afterRename], func(t *testing.T) {
			s := newStore(t)
			id, _ := NewID()
			if _, err := s.Put(id, bytes.NewBufferString("old")); err != nil {
				t.Fatal(err)
			}
			failure := errors.New("commit failed")
			commit := func(temp, dst string) error {
				// File writing and close must finish before the commit boundary.
				if err := s.Get(id, io.Discard); err != nil {
					t.Fatal("old ciphertext unreadable before replacement", err)
				}
				if afterRename {
					if err := os.Rename(temp, dst); err != nil {
						t.Fatal(err)
					}
				}
				return failure
			}
			if n, err := s.put(id, bytes.NewBufferString("new"), commit); !errors.Is(err, failure) || n != 0 {
				t.Fatalf("failed commit reported n=%d err=%v", n, err)
			}
			var got bytes.Buffer
			if err := s.Get(id, &got); err != nil {
				t.Fatal(err)
			}
			want := "old"
			if afterRename {
				want = "new"
			}
			if got.String() != want {
				t.Fatalf("surviving ciphertext: got %q want %q", got.String(), want)
			}
			if _, err := os.Stat(s.path(id) + ".tmp"); !os.IsNotExist(err) {
				t.Fatalf("temporary file left behind: %v", err)
			}
		})
	}
}

func TestBlobReadFailureNeverCommits(t *testing.T) {
	s := newStore(t)
	id, _ := NewID()
	if _, err := s.Put(id, bytes.NewBufferString("old")); err != nil {
		t.Fatal(err)
	}
	if _, err := s.put(id, brokenReader{}, func(string, string) error {
		t.Fatal("commit called after failed encryption input")
		return nil
	}); err == nil {
		t.Fatal("read failure was ignored")
	}
	var out bytes.Buffer
	if err := s.Get(id, &out); err != nil || out.String() != "old" {
		t.Fatalf("old ciphertext lost: %v", err)
	}
}

func TestBlobNestedDirectoriesAndReopen(t *testing.T) {
	root := t.TempDir()
	box, err := secret.LoadOrCreate(filepath.Join(root, "master.key"))
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(root, "nested", "new", "blobs")
	s, err := New(dir, box)
	if err != nil {
		t.Fatal(err)
	}
	id, _ := NewID()
	for _, payload := range []string{"first", "replacement"} {
		if _, err := s.Put(id, bytes.NewBufferString(payload)); err != nil {
			t.Fatal(err)
		}
		r, err := OpenReadOnly(dir, box)
		if err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		if err := r.Get(id, &out); err != nil || out.String() != payload {
			t.Fatalf("reopen failed: %v", err)
		}
	}
	if err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && strings.HasPrefix(d.Name(), ".gonetik-dir-") {
			t.Errorf("temporary directory left behind: %s", path)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestBlobCommitRefusesDirectoryDestination(t *testing.T) {
	dir := t.TempDir()
	temp, dst := filepath.Join(dir, "temp"), filepath.Join(dir, "destination")
	if err := os.WriteFile(temp, []byte("ciphertext"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(dst, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := commitBlob(temp, dst); err == nil {
		t.Fatal("directory destination accepted")
	}
	if data, err := os.ReadFile(temp); err != nil || string(data) != "ciphertext" {
		t.Fatal("failed replacement destroyed temporary file", err)
	}
	if err := makeDurableDir(temp); err == nil {
		t.Fatal("file accepted as directory")
	}
}
