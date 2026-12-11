package fsperm

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPrivateFileAndLinkProbe(t *testing.T) {
	dir := t.TempDir()
	if err := RestrictToOwner(dir); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "identity")
	if err := os.WriteFile(path, []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := CheckPrivateFile(f); err != nil {
		t.Fatal(err)
	}
	d, err := os.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if CheckPrivateFile(d) == nil || CheckPrivateFile(nil) == nil {
		t.Fatal("accepted non-file")
	}
	if err := ProbeHardLinks(dir); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 {
		t.Fatal("probe leaked files", err)
	}
}
