package blob

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

func TestBlobWindowsLockedDestination(t *testing.T) {
	s := newStore(t)
	id, _ := NewID()
	if _, err := s.Put(id, bytes.NewBufferString("old")); err != nil {
		t.Fatal(err)
	}
	path, err := windows.UTF16PtrFromString(s.path(id))
	if err != nil {
		t.Fatal(err)
	}
	// Deny deletion/replacement while permitting the verification read.
	h, err := windows.CreateFile(path, windows.GENERIC_READ, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(h)
	if n, err := s.Put(id, bytes.NewBufferString("new")); err == nil || n != 0 {
		t.Fatalf("locked replacement reported success: n=%d err=%v", n, err)
	}
	var out bytes.Buffer
	if err := s.Get(id, &out); err != nil || out.String() != "old" {
		t.Fatalf("locked destination lost: %v", err)
	}
}

func TestBlobWindowsLongDirectory(t *testing.T) {
	s := newStore(t)
	s.dir = filepath.Join(s.dir, strings.Repeat("a", 100), strings.Repeat("b", 100), strings.Repeat("c", 100))
	id, _ := NewID()
	if _, err := s.Put(id, bytes.NewBufferString("long-path ciphertext")); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := s.Get(id, &out); err != nil || out.String() != "long-path ciphertext" {
		t.Fatalf("long-path reopen: %v", err)
	}
}
