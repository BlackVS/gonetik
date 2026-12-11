package stateaccess

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestRecoveryGateRefusesEveryOwner(t *testing.T) {
	for _, kind := range []string{"empty", "malformed", "directory", "dangling_link"} {
		t.Run(kind, func(t *testing.T) {
			dir := t.TempDir()
			marker := filepath.Join(dir, RecoveryMarker)
			var err error
			switch kind {
			case "empty":
				err = os.WriteFile(marker, nil, 0600)
			case "directory":
				err = os.Mkdir(marker, 0700)
			case "dangling_link":
				err = os.Symlink(filepath.Join(dir, "absent"), marker)
				if err != nil {
					t.Skip("symlink creation unavailable", err)
				}
			default:
				err = os.WriteFile(marker, []byte(kind), 0600)
			}
			if err != nil {
				t.Fatal(err)
			}
			for _, exclusive := range []bool{false, true} {
				owner, err := Open(t.Context(), dir, exclusive)
				if owner != nil || !errors.Is(err, ErrRecoveryPending) {
					t.Fatalf("quarantined owner admitted: %v %v", owner, err)
				}
			}
			if _, err := os.Stat(filepath.Join(dir, ".gonetik-state.lock")); !os.IsNotExist(err) {
				t.Fatal("quarantined admission created a lock")
			}
		})
	}
}

func TestRecoveryGateChecksAfterOwnership(t *testing.T) {
	dir := t.TempDir()
	guard, err := acquire(t.Context(), filepath.Join(dir, ".gonetik-state.lock"), true)
	if err != nil {
		t.Fatal(err)
	}
	defer guard.Close()
	result := make(chan error, 1)
	go func() {
		owner, err := Open(t.Context(), dir, false)
		if owner != nil {
			owner.Close()
		}
		result <- err
	}()
	select {
	case err := <-result:
		t.Fatal("ownership did not wait", err)
	case <-time.After(100 * time.Millisecond):
	}
	if err = os.WriteFile(filepath.Join(dir, RecoveryMarker), nil, 0600); err != nil {
		t.Fatal(err)
	}
	guard.Close()
	if err = <-result; !errors.Is(err, ErrRecoveryPending) {
		t.Fatal("gate installed under exclusive ownership was missed", err)
	}
}

func TestRecoveryGateAliasAndInspectionError(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, RecoveryMarker), nil, 0600); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(t.TempDir(), "alias")
	if err := os.Symlink(dir, alias); err == nil {
		if _, err = Open(t.Context(), alias, false); !errors.Is(err, ErrRecoveryPending) {
			t.Fatal("alias bypassed gate", err)
		}
	}
	notDirectory := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(notDirectory, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := CheckRecoveryGate(notDirectory); err == nil {
		t.Fatal("invalid directory was treated as an absent gate")
	}
}
