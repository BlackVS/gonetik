package jobs

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"fmt"
	"io/fs"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/BlackVS/gonetik/internal/blob"
	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/driver"
	"github.com/BlackVS/gonetik/internal/secret"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
)

func TestBinaryBackupTaskReason(t *testing.T) {
	for _, definitionID := range []int64{0, 12} {
		t.Run(fmt.Sprint(definitionID), func(t *testing.T) {
			fcs := &fakeChangeSession{fakeSession: &fakeSession{export: exportV1, version: "7", uptime: 20 * time.Second}}
			e, st := testEngine(t, &midStreamDownDialer{succeedThru: 10, session: fcs}, nil)
			box, err := secret.New(make([]byte, 32))
			if err != nil {
				t.Fatal(err)
			}
			e.Box = box
			e.Blob, err = blob.NewOwned(t.TempDir(), box, st.BlobWork)
			if err != nil {
				t.Fatal(err)
			}
			ctx := context.Background()
			id, err := st.CreateDevice(ctx, domain.Device{Name: "fixture", Address: "x"})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := binaryBackupTask(ctx, e, domain.JobRun{DeviceID: id, DefinitionID: definitionID}); err != nil {
				t.Fatal(err)
			}
			rows, err := st.ListBinaryBackups(ctx, id, 10)
			if err != nil {
				t.Fatal(err)
			}
			want := "manual"
			if definitionID != 0 {
				want = "scheduled"
			}
			if len(rows) != 1 || rows[0].Reason != want {
				t.Fatalf("backups = %+v, want reason %s", rows, want)
			}
			if _, err := binaryBackupTask(ctx, e, domain.JobRun{DeviceID: id, ProtectBackup: true}); err != nil {
				t.Fatal(err)
			}
			rows, err = st.ListBinaryBackups(ctx, id, 10)
			if err != nil || len(rows) != 2 || !rows[0].Protected || rows[0].Reason != "manual" {
				t.Fatalf("protected backup: %+v %v", rows, err)
			}
		})
	}
}

// midStreamDownDialer succeeds for the first succeedThru dials, fails for
// the next few (simulating the device going briefly unreachable right after
// a reboot-inducing action), then succeeds again — unlike scriptedDialer
// (restore_test.go), which only models "down from the very first dial".
// Restore's own dial sequence (pre-restore safety backup, then the main
// push/load session) needs to succeed BEFORE waitForReturn's first probe
// simulates the post-reboot gap.
type midStreamDownDialer struct {
	dials       int
	succeedThru int
	failThru    int
	session     driver.Session
}

func (d *midStreamDownDialer) Dial(_ context.Context, _ domain.Device) (driver.Session, error) {
	d.dials++
	if d.dials > d.succeedThru && d.dials <= d.failThru {
		return nil, context.DeadlineExceeded
	}
	return d.session, nil
}

// TestRestoreLegacyV1DerivedBackup is a regression test for backups recorded
// by the original build: their rows carry the fleet-wide v1 derivation ref
// (and no sealed password), and restore must replay that exact derivation —
// they were briefly rejected as "unknown password ref" after the v2
// per-device scheme landed.
func TestRestoreLegacyV1DerivedBackup(t *testing.T) {
	fcs := &fakeChangeSession{fakeSession: &fakeSession{export: exportV1, version: "7", uptime: 20 * time.Second}}
	// Dials 1-2 (pre-restore safety backup, main restore session) succeed;
	// dial 3 (waitForReturn's first probe) simulates the post-reboot gap.
	d := &midStreamDownDialer{succeedThru: 2, failThru: 3, session: fcs}
	e, st := testEngine(t, d, nil)

	box, err := secret.New(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	blobStore, err := blob.NewOwned(t.TempDir(), box, st.BlobWork)
	if err != nil {
		t.Fatal(err)
	}
	e.Box = box
	e.Blob = blobStore

	ctx := context.Background()
	devID, _ := st.CreateDevice(ctx, domain.Device{Name: "r1", Address: "x"})
	dev, _ := st.GetDevice(ctx, devID)
	_ = dev

	// Seed a backup exactly as the v1 build recorded it: blob stored, row
	// with the fleet-wide derived ref, no sealed password.
	content := []byte("legacy-backup-bytes")
	sum := sha256.Sum256(content)
	blobID, _ := blob.NewID()
	if _, err := blobStore.Put(blobID, bytes.NewReader(content)); err != nil {
		t.Fatal(err)
	}
	backupID, err := st.InsertBinaryBackup(ctx, domain.BinaryBackup{
		DeviceID: devID, OSVersion: "7.20", BlobID: blobID,
		SHA256: hex.EncodeToString(sum[:]), SizeBytes: int64(len(content)), Reason: "manual",
	}, legacyBackupPasswordRef, nil)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := e.Restore(ctx, backupID); err != nil {
		t.Fatal(err)
	}
	want, err := box.DeriveHex(legacyBackupPasswordLabel, 24)
	if err != nil {
		t.Fatal(err)
	}
	if fcs.loadedPassword != want {
		t.Fatalf("restore loaded with %q, want the v1 fleet-wide derivation %q", fcs.loadedPassword, want)
	}
}

// TestBinaryBackupRestoreUsesTheExactSameSealedPassword is a regression test
// for the switch away from deterministic password derivation: BinaryBackup
// must generate a fresh random password and seal-and-store it (not derive
// one from the master key), and Restore must recover that exact same
// password — not some other value — to load the backup back onto the
// router. It also confirms two backups get two different passwords.
func TestBinaryBackupRestoreUsesTheExactSameSealedPassword(t *testing.T) {
	fcs := &fakeChangeSession{fakeSession: &fakeSession{export: exportV1, version: "7", uptime: 20 * time.Second}}
	// Dials 1-3 (initial backup, pre-restore safety backup, main restore
	// session) succeed; dial 4 (waitForReturn's first probe) simulates the
	// device being briefly down right after the reboot; dial 5+ succeed.
	d := &midStreamDownDialer{succeedThru: 3, failThru: 4, session: fcs}
	e, st := testEngine(t, d, nil)

	box, err := secret.New(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	blobStore, err := blob.NewOwned(t.TempDir(), box, st.BlobWork)
	if err != nil {
		t.Fatal(err)
	}
	e.Box = box
	e.Blob = blobStore

	ctx := context.Background()
	devID, err := st.CreateDevice(ctx, domain.Device{Name: "r1", Address: "x"})
	if err != nil {
		t.Fatal(err)
	}
	dev, _ := st.GetDevice(ctx, devID)

	res, err := e.BinaryBackup(ctx, dev, "manual")
	if err != nil {
		t.Fatal(err)
	}
	if len(fcs.savedPasswords) != 1 || fcs.savedPasswords[0] == "" {
		t.Fatalf("expected exactly one saved password, got %v", fcs.savedPasswords)
	}
	targetPassword := fcs.savedPasswords[0]

	if _, err := e.Restore(ctx, res.BackupID); err != nil {
		t.Fatal(err)
	}
	// Restore's own pre-restore safety backup also calls SaveBackup, so by
	// now there are two saved passwords; the one actually loaded back onto
	// the device must match the FIRST (target) backup's, not the safety
	// backup's, and the two must differ (proving each backup gets its own
	// random password rather than a shared/derived one).
	if len(fcs.savedPasswords) != 2 {
		t.Fatalf("expected a second (pre-restore safety) backup password, got %v", fcs.savedPasswords)
	}
	if fcs.savedPasswords[1] == targetPassword {
		t.Fatal("the pre-restore safety backup got the same password as the target backup; passwords should be independently random")
	}
	if fcs.loadedPassword != targetPassword {
		t.Fatalf("restore loaded with password %q, want the target backup's own password %q", fcs.loadedPassword, targetPassword)
	}
}

// Fail the password update after the engine has written the encrypted blob and
// inserted the candidate row. The transaction must roll back, and the engine
// must discharge the reservation by removing the unreferenced file.
func TestBinaryBackupPublicationFailureCleansFiles(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "backup.db")
	st, err := sqlite.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`CREATE TRIGGER reject_password BEFORE UPDATE OF password_sealed ON binary_backups
 BEGIN SELECT RAISE(ABORT, 'injected publication failure'); END`); err != nil {
		t.Fatal(err)
	}
	fcs := &fakeChangeSession{fakeSession: &fakeSession{version: "7"}}
	e := New(st, &fakeDialer{session: fcs}, nil, slog.New(slog.DiscardHandler), 1)
	e.Box, err = secret.New(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	blobDir := filepath.Join(dir, "blobs")
	e.Blob, err = blob.NewOwned(blobDir, e.Box, e.Store.BlobWork)
	if err != nil {
		t.Fatal(err)
	}
	id, err := st.CreateDevice(ctx, domain.Device{Name: "fixture", Address: "x"})
	if err != nil {
		t.Fatal(err)
	}
	dev, err := st.GetDevice(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	result, err := e.BinaryBackup(ctx, dev, "manual")
	if err == nil || !strings.Contains(err.Error(), "publish binary backup:") || !strings.Contains(err.Error(), "injected publication failure") {
		t.Fatalf("expected publication failure, got %v", err)
	}
	if result != (BinaryBackupResult{}) {
		t.Fatalf("failed publication returned a result: %+v", result)
	}
	for _, table := range []string{"binary_backups", "binary_blob_deletions"} {
		var count int
		if err := db.QueryRow("SELECT count(*) FROM " + table).Scan(&count); err != nil {
			t.Fatal(err)
		}
		if count != 0 {
			t.Fatalf("%s retained %d rows after failure", table, count)
		}
	}
	if err := filepath.WalkDir(blobDir, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !entry.IsDir() {
			t.Errorf("failed publication left file %s", path)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	// A subsequent backup proves that failure released the device and artifact
	// guards, and that rollback did not damage ordinary password publication.
	if _, err := db.Exec("DROP TRIGGER reject_password"); err != nil {
		t.Fatal(err)
	}
	result, err = e.BinaryBackup(ctx, dev, "manual")
	if err != nil {
		t.Fatal(err)
	}
	backup, ref, sealed, err := st.GetBinaryBackup(ctx, result.BackupID)
	if err != nil {
		t.Fatal(err)
	}
	password, err := e.resolveBinaryBackupPassword(backup.ID, dev.ID, ref, sealed)
	if err != nil {
		t.Fatal(err)
	}
	if len(fcs.savedPasswords) != 2 || password != fcs.savedPasswords[1] {
		t.Fatal("retry password association lost")
	}
	var data bytes.Buffer
	if err := e.Blob.Get(backup.BlobID, &data); err != nil {
		t.Fatal(err)
	}
	if data.String() != "fake-backup-bytes" {
		t.Fatal("retry payload mismatch")
	}
}
