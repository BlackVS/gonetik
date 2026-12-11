//go:build linux

package recoveryexport

import (
	"os"
	"path/filepath"
	"testing"
)

func TestInstallationAtomicPublicationDoesNotReplaceRacingDirectory(t *testing.T) {
	root := t.TempDir()
	source, target := filepath.Join(root, "source"), filepath.Join(root, "target")
	require(t, os.Mkdir(source, 0700))
	require(t, os.Mkdir(target, 0700))
	// An empty directory is enough: ordinary rename would replace it.
	before, err := os.Stat(target)
	require(t, err)
	if err = publishInstallationDirectory(source, target); err == nil {
		t.Fatal("atomic publication replaced a competing empty directory")
	}
	after, err := os.Stat(target)
	require(t, err)
	if !os.SameFile(before, after) {
		t.Fatal("competing directory identity changed")
	}
	if _, err = os.Stat(source); err != nil {
		t.Fatal("publication consumed the source on refusal")
	}
}
