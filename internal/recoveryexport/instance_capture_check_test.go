package recoveryexport

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/BlackVS/gonetik/internal/secret"
	"github.com/BlackVS/gonetik/internal/stateaccess"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
)

func captureCheckFixture(t *testing.T) string {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("capture uses the Linux storage profile")
	}
	dir := t.TempDir()
	material := bytes.Repeat([]byte{23}, 32)
	if err := os.WriteFile(filepath.Join(dir, "master.key"), material, 0600); err != nil {
		t.Fatal(err)
	}
	box, err := secret.New(material)
	if err != nil {
		t.Fatal(err)
	}
	st, err := sqlite.Open(filepath.Join(dir, "gonetik.db"))
	if err != nil {
		t.Fatal(err)
	}
	key, err := st.InitializeInstanceSigningKey(t.Context(), box)
	clear(key)
	if err != nil {
		t.Fatal(err)
	}
	if err = st.Close(); err != nil {
		t.Fatal(err)
	}
	return dir
}

func mutateCaptureCheck(t *testing.T, dir, query string) {
	t.Helper()
	db, err := sql.Open("sqlite", sqliteURI(filepath.Join(dir, "gonetik.db"), "mode=rw"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err = db.Exec(query); err != nil {
		t.Fatal(err)
	}
}

func TestInstanceCaptureCheck(t *testing.T) {
	dir := captureCheckFixture(t)
	database, err := os.ReadFile(filepath.Join(dir, "gonetik.db"))
	if err != nil {
		t.Fatal(err)
	}
	result, err := CheckInstanceCapture(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	if result.Scope != "state-prerequisites" || !instanceSchema.MatchString(result.SchemaVersion) || !instanceHex(result.ServiceNamespace, 32) || len(result.PendingChecks) != 3 {
		t.Fatalf("unexpected public result: %+v", result)
	}
	public, err := json.Marshal(result.SigningKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = ParseInstanceSigningPublicKey(public); err != nil {
		t.Fatal(err)
	}
	after, err := os.ReadFile(filepath.Join(dir, "gonetik.db"))
	if err != nil || !bytes.Equal(database, after) {
		t.Fatal("preflight changed application database")
	}
	key, err := os.ReadFile(filepath.Join(dir, "master.key"))
	if err != nil || !bytes.Equal(key, bytes.Repeat([]byte{23}, 32)) {
		t.Fatal("preflight changed master key")
	}
	owner, err := stateaccess.Open(t.Context(), dir, true)
	if err != nil {
		t.Fatalf("preflight retained ownership: %v", err)
	}
	owner.Close()
}

func TestInstanceCaptureCheckRefusals(t *testing.T) {
	for _, tc := range []struct {
		name, query, message string
	}{
		{"old schema", "DELETE FROM schema_migrations WHERE version=(SELECT max(version) FROM schema_migrations)", "migration history"},
		{"gap in schema", "DELETE FROM schema_migrations WHERE version=(SELECT min(version) FROM schema_migrations)", "migration history"},
		{"future schema", "INSERT INTO schema_migrations VALUES('9999_future','fixture')", "migration history"},
		{"missing signer", "DELETE FROM instance_signing_key", "signing identity is missing"},
		{"corrupt signer", "UPDATE instance_signing_key SET sealed_seed=x'0001'", "does not authenticate"},
		{"oversized signer", "UPDATE instance_signing_key SET sealed_seed=zeroblob(5000)", "signing identity is missing"},
		{"missing namespace", "DELETE FROM recovery_namespace", "recovery namespace"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := captureCheckFixture(t)
			mutateCaptureCheck(t, dir, tc.query)
			before, err := os.ReadFile(filepath.Join(dir, "gonetik.db"))
			if err != nil {
				t.Fatal(err)
			}
			if _, err = CheckInstanceCapture(t.Context(), dir); err == nil || !strings.Contains(err.Error(), tc.message) {
				t.Fatalf("unexpected refusal: %v", err)
			}
			after, err := os.ReadFile(filepath.Join(dir, "gonetik.db"))
			if err != nil || !bytes.Equal(before, after) {
				t.Fatal("refusal changed application database")
			}
		})
	}
}

func TestInstanceCaptureCheckFilesAndOwnership(t *testing.T) {
	for _, name := range []string{"gonetik.db", "master.key", ".gonetik-state.lock", "gonetik.db-wal"} {
		t.Run("linked "+name, func(t *testing.T) {
			dir := captureCheckFixture(t)
			p := filepath.Join(dir, name)
			if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
				t.Fatal(err)
			}
			if err := os.Symlink(filepath.Join(dir, "missing"), p); err != nil {
				t.Fatal(err)
			}
			if _, err := CheckInstanceCapture(t.Context(), dir); err == nil {
				t.Fatal("linked core state accepted")
			}
		})
	}
	for _, tc := range []struct {
		name string
		edit func(string) error
	}{
		{"wrong key", func(dir string) error {
			return os.WriteFile(filepath.Join(dir, "master.key"), bytes.Repeat([]byte{7}, 32), 0600)
		}},
		{"short key", func(dir string) error { return os.WriteFile(filepath.Join(dir, "master.key"), []byte{7}, 0600) }},
		{"oversized key", func(dir string) error {
			return os.WriteFile(filepath.Join(dir, "master.key"), make([]byte, 1024), 0600)
		}},
		{"public key file", func(dir string) error { return os.Chmod(filepath.Join(dir, "master.key"), 0644) }},
		{"rotation", func(dir string) error {
			return os.WriteFile(filepath.Join(dir, "master.key.rotating"), []byte("pending"), 0600)
		}},
		{"hardlinked key", func(dir string) error { return os.Link(filepath.Join(dir, "master.key"), filepath.Join(dir, "alias")) }},
		{"missing database", func(dir string) error { return os.Remove(filepath.Join(dir, "gonetik.db")) }},
		{"missing key", func(dir string) error { return os.Remove(filepath.Join(dir, "master.key")) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := captureCheckFixture(t)
			if err := tc.edit(dir); err != nil {
				t.Fatal(err)
			}
			if _, err := CheckInstanceCapture(t.Context(), dir); err == nil {
				t.Fatal("invalid state accepted")
			}
		})
	}
	dir := captureCheckFixture(t)
	owner, err := stateaccess.Open(t.Context(), dir, false)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Millisecond)
	defer cancel()
	if _, err = CheckInstanceCapture(ctx, dir); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("active instance admitted: %v", err)
	}
	owner.Close()
	ctx, cancel = context.WithCancel(t.Context())
	cancel()
	if _, err = CheckInstanceCapture(ctx, dir); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancellation ignored: %v", err)
	}
}

func TestInstanceCaptureCheckPlatform(t *testing.T) {
	if runtime.GOOS == "linux" {
		t.Skip("non-Linux refusal")
	}
	if _, err := CheckInstanceCapture(t.Context(), t.TempDir()); err == nil || !strings.Contains(err.Error(), "Linux storage profile") {
		t.Fatalf("unsupported profile accepted: %v", err)
	}
}

func TestInstanceCaptureCheckCommittedWAL(t *testing.T) {
	dir := captureCheckFixture(t)
	db, err := sql.Open("sqlite", sqliteURI(filepath.Join(dir, "gonetik.db"), "mode=rw&_pragma=journal_mode(WAL)"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	// Keep the connection open to retain committed WAL pages, as can remain
	// after interruption. No writer runs while the prerequisite check executes.
	namespace := strings.Repeat("a", 32)
	if _, err = db.Exec("UPDATE recovery_namespace SET id=?", namespace); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(filepath.Join(dir, "gonetik.db-wal"))
	if err != nil || info.Size() == 0 {
		t.Fatal("fixture has no committed WAL")
	}
	result, err := CheckInstanceCapture(t.Context(), dir)
	if err != nil || result.ServiceNamespace != namespace {
		t.Fatalf("committed WAL state omitted: %+v %v", result, err)
	}
	alias := filepath.Join(t.TempDir(), "linked-state")
	if err = os.Symlink(dir, alias); err != nil {
		t.Fatal(err)
	}
	if _, err = CheckInstanceCapture(t.Context(), alias); err == nil {
		t.Fatal("linked data root accepted")
	}
}
