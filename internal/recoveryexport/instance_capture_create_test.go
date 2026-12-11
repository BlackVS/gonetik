package recoveryexport

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"filippo.io/age"
	"github.com/BlackVS/gonetik/internal/blob"
	"github.com/BlackVS/gonetik/internal/secret"
	"github.com/BlackVS/gonetik/internal/stateaccess"
)

func captureCreateFixture(t *testing.T) (InstanceCaptureOptions, *age.X25519Identity, ed25519.PublicKey) {
	t.Helper()
	plan := capturePlanFixture(t)
	identity, err := age.GenerateX25519Identity()
	require(t, err)
	check, err := CheckInstanceCapture(t.Context(), plan.Config.DataDir)
	require(t, err)
	raw, err := json.Marshal(check.SigningKey)
	require(t, err)
	public, err := ParseInstanceSigningPublicKey(raw)
	require(t, err)
	// This fixture is small; do not require production-sized free disk space.
	limits := DefaultInstanceValidationLimits()
	limits.PayloadBytes = 64 << 20
	limits.CiphertextBytes = 80 << 20
	return InstanceCaptureOptions{Plan: plan, OperationDirectory: filepath.Join(t.TempDir(), "operation"), Recipient: identity.Recipient().String(), ProducerVersion: "fixture", ProducerCommit: strings.Repeat("a", 40), Limits: limits, CaptureTimeout: time.Minute, AssemblyTimeout: time.Minute}, identity, public
}

func TestInstanceCaptureCreateAndRetry(t *testing.T) {
	o, identity, public := captureCreateFixture(t)
	before, err := os.ReadFile(o.Plan.Config.DBPath())
	require(t, err)
	result, err := CaptureInstanceArchive(t.Context(), o)
	require(t, err)
	file, err := os.Open(result.Path)
	require(t, err)
	verified, err := ValidateInstanceArchive(t.Context(), file, identity, public, o.Limits)
	file.Close()
	require(t, err)
	if verified.SnapshotID != result.SnapshotID || verified.Files != 5 {
		t.Fatalf("unexpected verified capture: %+v", verified)
	}
	after, err := os.ReadFile(o.Plan.Config.DBPath())
	require(t, err)
	if !bytes.Equal(before, after) {
		t.Fatal("capture mutated source database")
	}
	// An active source owner must not prevent retry of completed frozen staging.
	owner, err := stateaccess.Open(t.Context(), o.Plan.Config.DataDir, false)
	require(t, err)
	defer owner.Close()
	o.Plan = InstancePlanOptions{}
	require(t, os.WriteFile(filepath.Join(o.OperationDirectory, "operation.json.next"), []byte("interrupted replacement"), 0600))
	retry, err := CaptureInstanceArchive(t.Context(), o)
	require(t, err)
	if retry.SHA256 != result.SHA256 {
		t.Fatal("retry replaced published ciphertext")
	}
	require(t, DiscardInstanceCaptureStaging(t.Context(), o.OperationDirectory))
	require(t, DiscardInstanceCaptureStaging(t.Context(), o.OperationDirectory))
	if _, err = os.Stat(result.Path); err != nil {
		t.Fatal("plaintext cleanup removed archive")
	}
	if _, err = os.Stat(filepath.Join(o.OperationDirectory, "payloads", "state", "master-key")); !os.IsNotExist(err) {
		t.Fatal("plaintext key remains")
	}
	if _, err = CaptureInstanceArchive(t.Context(), o); err == nil {
		t.Fatal("discarded staging resumed")
	}
}

func TestInstanceCaptureCreateWAL(t *testing.T) {
	o, _, _ := captureCreateFixture(t)
	db, err := sql.Open("sqlite", sqliteURI(o.Plan.Config.DBPath(), "mode=rw&_pragma=journal_mode(WAL)&_pragma=wal_autocheckpoint(0)"))
	require(t, err)
	defer db.Close()
	_, err = db.Exec("INSERT INTO devices(name,address,created_at,updated_at) VALUES('WAL-only','192.0.2.10','now','now')")
	require(t, err)
	_, err = CaptureInstanceArchive(t.Context(), o)
	require(t, err)
	snapshot, err := sql.Open("sqlite", sqliteURI(filepath.Join(o.OperationDirectory, "payloads", "state", "database"), "mode=ro&immutable=1"))
	require(t, err)
	defer snapshot.Close()
	var name string
	require(t, snapshot.QueryRow("SELECT name FROM devices").Scan(&name))
	if name != "WAL-only" {
		t.Fatal("committed WAL row missing from standalone snapshot")
	}
}

func TestInstanceCaptureCreateFailures(t *testing.T) {
	for _, failure := range []string{"low-space", "copy", "snapshot", "cancel", "budget"} {
		t.Run(failure, func(t *testing.T) {
			o, _, _ := captureCreateFixture(t)
			ops := instanceCaptureOps{instanceArchiveSpace, snapshotInstanceDatabase, copyInstanceCaptureFile}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			switch failure {
			case "low-space":
				ops.space = func(string, int64) error { return errors.New("injected low capacity") }
			case "copy":
				ops.copy = func(context.Context, InstanceInventoryEntry, string, []byte) error {
					return errors.New("injected copy failure")
				}
			case "snapshot":
				ops.snapshot = func(context.Context, string, string, int64) error { return errors.New("injected SQLite failure") }
			case "cancel":
				ops.copy = func(context.Context, InstanceInventoryEntry, string, []byte) error { cancel(); return ctx.Err() }
			case "budget":
				o.Limits.PayloadBytes = 1
			}
			if _, err := captureInstanceArchive(ctx, o, ops); err == nil {
				t.Fatal("failed capture succeeded")
			}
			var record instanceCaptureRecord
			require(t, readCaptureJSON(filepath.Join(o.OperationDirectory, "operation.json"), 16<<10, &record))
			if record.Phase != "capture_failed" {
				t.Fatalf("failure evidence lost: %+v", record)
			}
			if _, err := os.Stat(filepath.Join(o.OperationDirectory, "publication", "archive.tar.age")); !os.IsNotExist(err) {
				t.Fatal("failed capture published archive")
			}
			if _, err := CaptureInstanceArchive(t.Context(), o); err == nil {
				t.Fatal("partial capture silently resumed")
			}
			owner, err := stateaccess.Open(t.Context(), o.Plan.Config.DataDir, true)
			require(t, err)
			owner.Close()
		})
	}
}

func TestInstanceCaptureCreateRefusesSourceOutput(t *testing.T) {
	o, _, _ := captureCreateFixture(t)
	o.OperationDirectory = filepath.Join(o.Plan.Config.DataDir, "operation")
	if _, err := CaptureInstanceArchive(t.Context(), o); err == nil {
		t.Fatal("capture operation inside source accepted")
	}
	if _, err := os.Stat(o.OperationDirectory); !os.IsNotExist(err) {
		t.Fatal("refused operation changed source tree")
	}
}

func TestInstanceCaptureDiscardRefusesUnexpectedFiles(t *testing.T) {
	o, _, _ := captureCreateFixture(t)
	_, err := CaptureInstanceArchive(t.Context(), o)
	require(t, err)
	path := filepath.Join(o.OperationDirectory, "payloads", "unexpected")
	require(t, os.WriteFile(path, []byte("unowned"), 0600))
	if err = DiscardInstanceCaptureStaging(t.Context(), o.OperationDirectory); err == nil {
		t.Fatal("unexpected file accepted during discard")
	}
	if _, err = os.Stat(filepath.Join(o.OperationDirectory, "payloads", "state", "master-key")); err != nil {
		t.Fatal("discard removed payloads before validation")
	}
}

func TestInstanceCaptureCreateTransferJournals(t *testing.T) {
	o, _, _ := captureCreateFixture(t)
	id := strings.Repeat("c", 32)
	mutateCaptureCheck(t, o.Plan.Config.DataDir, "INSERT INTO external_copies(run_id,device_id,definition_id,destination_id,operation_id,intent,phase,remote_started,closed) VALUES(1,1,1,1,'"+id+"','{}','abandoned',1,1)")
	root := o.Plan.Config.DataDir + "-external-copies"
	dir := filepath.Join(root, id)
	require(t, os.MkdirAll(dir, 0700))
	t.Cleanup(func() { os.RemoveAll(root) })
	for _, name := range []string{"transfer.sqlite", "transfer.sqlite.multipart"} {
		db, err := sql.Open("sqlite", sqliteURI(filepath.Join(dir, name), "mode=rwc&_pragma=journal_mode(WAL)&_pragma=wal_autocheckpoint(0)"))
		require(t, err)
		defer db.Close()
		_, err = db.Exec("CREATE TABLE s3_copy(id INTEGER PRIMARY KEY,record BLOB); INSERT INTO s3_copy VALUES(1,'retained WAL checkpoint')")
		require(t, err)
	}
	_, err := CaptureInstanceArchive(t.Context(), o)
	require(t, err)
	for _, name := range []string{"transfer.sqlite", "transfer.sqlite.multipart"} {
		path := filepath.Join(o.OperationDirectory, "payloads", "state", "external-copies", id, name)
		db, err := sql.Open("sqlite", sqliteURI(path, "mode=ro&immutable=1"))
		require(t, err)
		var record string
		require(t, db.QueryRow("SELECT record FROM s3_copy WHERE id=1").Scan(&record))
		db.Close()
		if record != "retained WAL checkpoint" {
			t.Fatal("journal snapshot omitted committed WAL data")
		}
		if _, err = os.Stat(path + "-wal"); !os.IsNotExist(err) {
			t.Fatal("snapshot depends on a staged WAL sidecar")
		}
	}
}

func TestInstanceCaptureAssemblyFailureRetriesFrozenState(t *testing.T) {
	o, _, _ := captureCreateFixture(t)
	limits := o.Limits
	o.Limits.CiphertextBytes = 1
	if _, err := CaptureInstanceArchive(t.Context(), o); err == nil {
		t.Fatal("archive byte ceiling ignored")
	}
	var record instanceCaptureRecord
	require(t, readCaptureJSON(filepath.Join(o.OperationDirectory, "operation.json"), 16<<10, &record))
	if record.Phase != "staged" {
		t.Fatal("assembly failure lost reusable staging checkpoint")
	}
	o.Limits = limits
	o.Plan = InstancePlanOptions{}
	_, err := CaptureInstanceArchive(t.Context(), o)
	require(t, err)
}

func TestInstanceCaptureDiscardAlteredPayload(t *testing.T) {
	o, _, _ := captureCreateFixture(t)
	_, err := CaptureInstanceArchive(t.Context(), o)
	require(t, err)
	path := filepath.Join(o.OperationDirectory, "payloads", "state", "master-key")
	require(t, os.WriteFile(path, bytes.Repeat([]byte{99}, 32), 0600))
	if err = DiscardInstanceCaptureStaging(t.Context(), o.OperationDirectory); err == nil {
		t.Fatal("cleanup deleted altered payload")
	}
	if _, err = os.Stat(path); err != nil {
		t.Fatal("altered payload was removed")
	}
}

func TestInstanceCaptureCreateArtifactInventory(t *testing.T) {
	o, identity, _ := captureCreateFixture(t)
	f := seedCertificates(t)
	o.Plan.Config.DataDir = f.dir
	material, err := os.ReadFile(o.Plan.Config.MasterKeyPath())
	require(t, err)
	box, err := secret.New(material)
	clear(material)
	require(t, err)
	seed := bytes.Repeat([]byte{7}, ed25519.SeedSize)
	sealed, err := box.Seal(seed, secret.InstanceSigningKeyAAD())
	require(t, err)
	mutate(t, f.dir, "INSERT INTO instance_signing_key(id,sealed_seed,created_at) VALUES(1,?,'now')", sealed)
	id := strings.Repeat("d", 32)
	mutate(t, f.dir, "INSERT INTO recovery_operations(id,state,intent_digest,generation,archive_digest,archive_bytes,preview_digest,created_at,updated_at) VALUES('"+id+"','committed','"+strings.Repeat("1", 64)+"',1,'"+strings.Repeat("2", 64)+"',1,'"+strings.Repeat("3", 64)+"','now','now'); INSERT INTO recovery_files(blob_id,operation_id,state,bytes,sha256) VALUES('"+id+"','"+id+"','staged',1,'"+strings.Repeat("4", 64)+"')")
	store, err := blob.New(filepath.Join(f.dir, "recovery", "blobs"), box)
	require(t, err)
	_, err = store.Put(id, strings.NewReader("synthetic imported payload"))
	require(t, err)
	result, err := CaptureInstanceArchive(t.Context(), o)
	require(t, err)
	archive, err := os.Open(result.Path)
	require(t, err)
	defer archive.Close()
	public := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
	_, err = ValidateInstanceArchive(t.Context(), archive, identity, public, o.Limits)
	require(t, err)
	for _, relative := range []string{"blobs/" + f.blobID[:2] + "/" + f.blobID + ".age", "blobs/11/" + publicOperation + ".age", "blobs/22/" + privateOperation + ".age", "recovery/blobs/dd/" + id + ".age"} {
		source, err := os.ReadFile(filepath.Join(f.dir, filepath.FromSlash(relative)))
		require(t, err)
		copied, err := os.ReadFile(filepath.Join(o.OperationDirectory, "payloads", "state", filepath.FromSlash(relative)))
		require(t, err)
		if !bytes.Equal(source, copied) {
			t.Fatalf("capture changed %s", relative)
		}
	}
}

func TestInstanceCaptureSealedPublicationLoss(t *testing.T) {
	o, _, _ := captureCreateFixture(t)
	_, err := CaptureInstanceArchive(t.Context(), o)
	require(t, err)
	publication := filepath.Join(o.OperationDirectory, "publication")
	require(t, os.Rename(publication, filepath.Join(o.OperationDirectory, "retained-publication")))
	o.Plan = InstancePlanOptions{}
	if _, err = CaptureInstanceArchive(t.Context(), o); err == nil {
		t.Fatal("sealed publication loss silently created replacement ciphertext")
	}
	if _, err = os.Stat(publication); !os.IsNotExist(err) {
		t.Fatal("retry recreated a missing sealed publication")
	}
}

// A time-sync correction can step the wall clock backwards while a capture runs.
// The manifest's end must still not precede its start, or validation rejects the
// capture after the service has already been paused for it.
func TestCaptureFinishedSurvivesABackwardClockStep(t *testing.T) {
	begun := time.Now()
	// The wall clock read at the start was an hour ahead of what it reads now.
	started := begun.UTC().Add(time.Hour)
	finished := captureFinished(started, begun)
	if finished.Before(started) || finished.Sub(started) > time.Minute {
		t.Fatalf("capture end %s for start %s", finished, started)
	}
	// The current wall clock, which the capture used before, is behind the start.
	if !time.Now().UTC().Before(started) {
		t.Fatal("the fixture does not model a clock that stepped backwards")
	}
	if !strings.HasSuffix(finished.Format(time.RFC3339Nano), "Z") {
		t.Fatal("the capture end must stay in UTC for the manifest")
	}
}
