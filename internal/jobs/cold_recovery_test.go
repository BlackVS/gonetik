package jobs

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/retention"
	"github.com/BlackVS/gonetik/internal/secret"
	"github.com/BlackVS/gonetik/internal/snapshot"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
)

// TestColdDataRecovery exercises the documented stopped-set copy with real
// SQLite, sealing and blob encryption. No Engine or scheduler is started.
func TestColdDataRecovery(t *testing.T) {
	ctx := context.Background()
	source := newRotateFixture(t)
	// The rotation fixture deliberately tests blobs and rows independently. Link
	// its retained binary row to the real blob for this end-to-end data-set check.
	if err := source.st.DeleteBinaryBackup(ctx, source.backupID); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(source.blobPlain)
	id, err := source.st.InsertBinaryBackup(ctx, domain.BinaryBackup{DeviceID: source.devID, BlobID: source.blobID, SHA256: hex.EncodeToString(sum[:]), SizeBytes: int64(len(source.blobPlain)), OSVersion: "synthetic", Reason: "manual"}, backupPasswordSealedRef, nil)
	if err != nil {
		t.Fatal(err)
	}
	source.backupID = id
	sealed, err := source.oldBox.Seal([]byte(source.backupPass), secret.BinaryBackupPasswordAAD(id))
	if err != nil {
		t.Fatal(err)
	}
	if err := source.st.SetBinaryBackupPassword(ctx, id, sealed); err != nil {
		t.Fatal(err)
	}
	texts := []string{"/system identity\nset name=cold-recovery-before\n", "/system identity\nset name=cold-recovery-after\n"}
	var snapshotIDs []int64
	for _, text := range texts {
		digest := sha256.Sum256([]byte(text))
		id, err := source.st.InsertSnapshot(ctx, domain.ConfigSnapshot{DeviceID: source.devID, Changed: true, SHA256: hex.EncodeToString(digest[:])}, snapshot.Compress(text), snapshot.Compress(text))
		if err != nil {
			t.Fatal(err)
		}
		snapshotIDs = append(snapshotIDs, id)
	}
	policy := retention.Policy{KeepLast: 4, Timezone: "UTC"}
	if _, err := source.st.SaveRetentionDraft(ctx, policy, 0, "fixture"); err != nil {
		t.Fatal(err)
	}
	if _, err := source.st.SelectRetentionDraft(ctx, 1, 0, "fixture"); err != nil {
		t.Fatal(err)
	}
	jobID, err := source.st.CreateJobDef(ctx, domain.JobDefinition{Name: "weekly-fixture", Kind: domain.JobConfigBackup, CronExpr: "0 0 * * 1", Enabled: true, Targets: domain.TargetSelector{Devices: []int64{source.devID}}})
	if err != nil {
		t.Fatal(err)
	}
	source.verify(t)
	if err := source.st.Close(); err != nil {
		t.Fatal(err)
	}
	originalDir := filepath.Dir(source.masterKeyPath)
	originalHashes := coldFileHashes(t, originalDir)
	recoveredDir := t.TempDir()
	started := time.Now()
	coldCopyFiles(t, originalDir, recoveredDir)
	if !reflect.DeepEqual(originalHashes, coldFileHashes(t, recoveredDir)) {
		t.Fatal("cold copy differs from source checksums")
	}
	recovered := *source
	recovered.masterKeyPath = filepath.Join(recoveredDir, "master.key")
	recovered.blobDir = filepath.Join(recoveredDir, "blobs")
	openRecovered := func() {
		t.Helper()
		var err error
		recovered.st, err = sqlite.Open(filepath.Join(recoveredDir, "gonetik.db"))
		if err != nil {
			t.Fatal(err)
		}
	}
	openRecovered()
	t.Cleanup(func() { recovered.st.Close() })
	verifyRecovered := func(enabled bool) {
		t.Helper()
		recovered.verify(t) // Loads the copied key from disk, not the source box.
		history, err := recovered.st.ListSnapshots(ctx, source.devID, 10)
		if err != nil || len(history) != len(texts) {
			t.Fatalf("history mismatch: %v", err)
		}
		for i, id := range snapshotIDs {
			raw, canon, err := recovered.st.SnapshotBlobs(ctx, id)
			if err != nil {
				t.Fatal(err)
			}
			for _, body := range [][]byte{raw, canon} {
				got, err := snapshot.Decompress(body)
				if err != nil || got != texts[i] {
					t.Fatalf("snapshot readback failed: %v", err)
				}
			}
		}
		metadata, _, _, err := recovered.st.GetBinaryBackup(ctx, recovered.backupID)
		if err != nil || metadata.BlobID != recovered.blobID || metadata.SHA256 != hex.EncodeToString(sum[:]) || metadata.SizeBytes != int64(len(recovered.blobPlain)) {
			t.Fatalf("binary metadata mismatch: %v", err)
		}
		devices, err := recovered.st.ListDevices(ctx)
		if err != nil || len(devices) != 1 || devices[0].ID != source.devID || devices[0].CredentialID != source.credID {
			t.Fatalf("inventory mismatch: %v", err)
		}
		selected, err := recovered.st.GetRetentionSelection(ctx)
		if err != nil || selected.Revision != 1 || selected.Mode != "calendar" || selected.Policy != policy {
			t.Fatalf("policy mismatch: %+v %v", selected, err)
		}
		job, err := recovered.st.JobDefByID(ctx, jobID)
		if err != nil || job.Enabled != enabled || job.CronExpr != "0 0 * * 1" || !reflect.DeepEqual(job.Targets.Devices, []int64{source.devID}) {
			t.Fatalf("schedule mismatch: %+v %v", job, err)
		}
	}
	verifyRecovered(true)
	// A restored enabled schedule remains enabled. Disable it explicitly before
	// any serve/Engine startup; opening the store alone executes no jobs.
	if err := recovered.st.SetJobDefEnabled(ctx, jobID, false); err != nil {
		t.Fatal(err)
	}
	verifyRecovered(false)
	oldKey, err := os.ReadFile(recovered.masterKeyPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := recovered.st.Close(); err != nil {
		t.Fatal(err)
	}
	recovered.st, err = sqlite.OpenForRotation(ctx, filepath.Join(recoveredDir, "gonetik.db"))
	if err != nil {
		t.Fatal(err)
	}
	if err := RotateMasterKey(ctx, recovered.st, recovered.blobDir, recovered.masterKeyPath, slog.New(slog.DiscardHandler)); err != nil {
		t.Fatal(err)
	}
	newKey, err := os.ReadFile(recovered.masterKeyPath)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(oldKey, newKey) {
		t.Fatal("copied key was not rotated")
	}
	if err := recovered.st.Close(); err != nil {
		t.Fatal(err)
	}
	openRecovered()
	verifyRecovered(false)
	if !reflect.DeepEqual(originalHashes, coldFileHashes(t, originalDir)) {
		t.Fatal("recovery mutated the original stopped set")
	}
	t.Logf("Reopened and verified %d copied files, disabled the restored schedule, rotated the copied key and rechecked older artifacts in %s; no scheduler or router was started", len(originalHashes), time.Since(started))
}

// These helpers only handle fresh test directories and deliberately reject
// symlinks or special files; they are not a production backup implementation.
func coldFileHashes(t *testing.T, root string) map[string][32]byte {
	t.Helper()
	out := map[string][32]byte{}
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			return nil
		}
		if !d.Type().IsRegular() {
			t.Fatalf("unexpected non-regular fixture file: %s", path)
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		out[rel] = sha256.Sum256(data)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}
func coldCopyFiles(t *testing.T, src, dst string) {
	t.Helper()
	err := filepath.WalkDir(src, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0700)
		}
		if !d.Type().IsRegular() {
			t.Fatalf("unexpected non-regular fixture file: %s", path)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		f, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			return err
		}
		_, writeErr := f.Write(data)
		closeErr := f.Close()
		if writeErr != nil {
			return writeErr
		}
		return closeErr
	})
	if err != nil {
		t.Fatal(err)
	}
}
