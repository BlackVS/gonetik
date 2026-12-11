//go:build windows

package fsperm

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestPrivateFileRejectsPublicACL(t *testing.T) {
	dir := t.TempDir()
	if err := RestrictToOwner(dir); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "fixture.txt")
	if err := os.WriteFile(path, []byte("synthetic"), 0600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("icacls", path, "/grant", "*S-1-1-0:R", "/Q").CombinedOutput(); err != nil {
		t.Fatalf("fixture ACL: %v %s", err, out)
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if CheckPrivateFile(f) == nil {
		t.Fatal("accepted Everyone read permission")
	}
}
