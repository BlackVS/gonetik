package sqlite

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/BlackVS/gonetik/internal/stateaccess"
)

func TestRecoveryGatePrecedesDatabaseOpen(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "gonetik.db")
	original := []byte("unopened recovery payload")
	if err := os.WriteFile(path, original, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, stateaccess.RecoveryMarker), nil, 0600); err != nil {
		t.Fatal(err)
	}
	for _, exclusive := range []bool{false, true} {
		st, err := openOwned(t.Context(), path, exclusive)
		if st != nil || !errors.Is(err, stateaccess.ErrRecoveryPending) {
			t.Fatalf("database path was opened: %v %v", st, err)
		}
	}
	actual, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(actual, original) {
		t.Fatal("quarantined database changed", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 2 {
		t.Fatal("quarantined open created state", err)
	}
}
