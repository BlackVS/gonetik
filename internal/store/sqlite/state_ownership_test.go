package sqlite

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestRotationRefusalDoesNotInitializeState(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "gonetik.db")
	ordinary, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer ordinary.Close()
	keyPath := filepath.Join(dir, "master.key")
	key := bytes.Repeat([]byte{7}, 32)
	if err := os.WriteFile(keyPath, key, 0600); err != nil {
		t.Fatal(err)
	}
	// A different database in the same state directory must not be created or
	// migrated before exclusive ownership is acquired.
	other := filepath.Join(dir, "must-not-exist.db")
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if st, err := OpenForRotation(ctx, other); !errors.Is(err, context.DeadlineExceeded) {
		if st != nil {
			st.Close()
		}
		t.Fatalf("rotation acquisition: %v", err)
	}
	if _, err := os.Stat(other); !os.IsNotExist(err) {
		t.Fatalf("database initialized: %v", err)
	}
	got, err := os.ReadFile(keyPath)
	if err != nil || !bytes.Equal(got, key) {
		t.Fatal("key changed", err)
	}
	if _, err := os.Stat(keyPath + ".rotating"); !os.IsNotExist(err) {
		t.Fatal("rotation started", err)
	}
}

func TestUnfinishedRotationRefusesBeforeDatabaseCreation(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "master.key.rotating"), []byte("pending"), 0600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "gonetik.db")
	if st, err := Open(path); err == nil {
		st.Close()
		t.Fatal("unfinished rotation admitted")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("database initialized", err)
	}
	st, err := OpenForRotation(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	st.Close()
}
