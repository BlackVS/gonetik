//go:build linux || darwin || freebsd || openbsd || netbsd || dragonfly

package stateaccess

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestLockFileExcludesAndReleases(t *testing.T) {
	path := filepath.Join(t.TempDir(), "run.lock")
	held, err := LockFile(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	// A caller that does not want to wait passes a finished context.
	done, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err = LockFile(done, path); !errors.Is(err, ErrLockBusy) {
		t.Fatalf("second holder: %v", err)
	}
	// A caller that waits gets the lock once it is released.
	go func() {
		time.Sleep(50 * time.Millisecond)
		held.Close()
	}()
	wait, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	next, err := LockFile(wait, path)
	if err != nil {
		t.Fatal("the lock was not handed over on release", err)
	}
	next.Close()
}

// A lock path in a directory others can write may be replaced by a link. The
// lock must not be taken on, or created at, the link's target.
func TestLockFileRefusesSymbolicLink(t *testing.T) {
	dir := t.TempDir()
	target, link := filepath.Join(dir, "target"), filepath.Join(dir, "lock")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if guard, err := LockFile(t.Context(), link); err == nil {
		guard.Close()
		t.Fatal("a lock was taken through a dangling symbolic link")
	}
	if _, err := os.Lstat(target); !os.IsNotExist(err) {
		t.Fatal("the link's target was created")
	}
	if err := os.WriteFile(target, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if guard, err := LockFile(t.Context(), link); err == nil {
		guard.Close()
		t.Fatal("a lock was taken through a symbolic link to an existing file")
	}
}
