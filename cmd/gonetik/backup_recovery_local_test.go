package main

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"filippo.io/age"
	"github.com/BlackVS/gonetik/internal/blob"
	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/fsperm"
	"github.com/BlackVS/gonetik/internal/recoveryexport"
	"github.com/BlackVS/gonetik/internal/secret"
	"github.com/BlackVS/gonetik/internal/snapshot"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
)

func recoveryMust(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

type recoveryCLIFixture struct{ root, cfg, data, archive, identity string }

func seedRecoveryCLI(t *testing.T) recoveryCLIFixture {
	t.Helper()
	ctx := context.Background()
	f := recoveryCLIFixture{root: t.TempDir()}
	recoveryMust(t, fsperm.RestrictToOwner(f.root))
	source := filepath.Join(f.root, "source")
	recoveryMust(t, os.Mkdir(source, 0700))
	st, err := sqlite.Open(filepath.Join(source, "gonetik.db"))
	recoveryMust(t, err)
	box, err := secret.LoadOrCreate(filepath.Join(source, "master.key"))
	recoveryMust(t, err)
	device, err := st.CreateDevice(ctx, domain.Device{Name: "source-router", Address: "192.0.2.1"})
	recoveryMust(t, err)
	blobs, err := blob.NewOwned(filepath.Join(source, "blobs"), box, st.BlobWork)
	recoveryMust(t, err)
	id, err := blob.NewID()
	recoveryMust(t, err)
	payload := []byte("synthetic binary payload")
	_, err = blobs.Put(id, bytes.NewReader(payload))
	recoveryMust(t, err)
	hash := sha256.Sum256(payload)
	backup, err := st.InsertBinaryBackup(ctx, domain.BinaryBackup{DeviceID: device, BlobID: id, SHA256: hex.EncodeToString(hash[:]), SizeBytes: int64(len(payload)), OSVersion: "7.fixture"}, secret.SealedBinaryBackupPasswordRef, nil)
	recoveryMust(t, err)
	sealed, err := box.Seal([]byte("synthetic-password"), secret.BinaryBackupPasswordAAD(backup))
	recoveryMust(t, err)
	recoveryMust(t, st.SetBinaryBackupPassword(ctx, backup, sealed))
	text := "/system identity\nset name=source-router\n"
	hash = sha256.Sum256([]byte(text))
	_, err = st.InsertSnapshot(ctx, domain.ConfigSnapshot{DeviceID: device, SHA256: hex.EncodeToString(hash[:]), Reason: domain.ReasonManual}, snapshot.Compress(text), snapshot.Compress(text))
	recoveryMust(t, err)
	recoveryMust(t, st.Close())
	reader, err := recoveryexport.OpenColdCopy(source, recoveryexport.DefaultLimits())
	recoveryMust(t, err)
	identity, err := age.GenerateX25519Identity()
	recoveryMust(t, err)
	f.archive = filepath.Join(f.root, "archive.tar.age")
	_, err = reader.WriteArchive(ctx, recoveryexport.Selection{DeviceIDs: []int64{device}, Kinds: []recoveryexport.Kind{recoveryexport.Plain, recoveryexport.Binary}}, recoveryexport.ArchiveOptions{OutputPath: f.archive, Recipient: identity.Recipient().String(), ProducerVersion: "cli-test", Limits: recoveryexport.DefaultArchiveLimits()})
	recoveryMust(t, err)
	recoveryMust(t, reader.Close())
	// This source tree is created and owned entirely by this test.
	recoveryMust(t, os.RemoveAll(source))
	f.identity = filepath.Join(f.root, "identity.txt")
	recoveryMust(t, os.WriteFile(f.identity, []byte(identity.String()+"\n"), 0600))
	f.data, f.cfg = filepath.Join(f.root, "destination"), filepath.Join(f.root, "config.yaml")
	recoveryMust(t, os.WriteFile(f.cfg, []byte(fmt.Sprintf("data_dir: %q\n", filepath.ToSlash(f.data))), 0600))
	return f
}

func (f recoveryCLIFixture) run(t *testing.T, args ...string) ([]byte, error) {
	t.Helper()
	if binary := os.Getenv("GONETIK_RECOVERY_CLI_BINARY"); binary != "" {
		command := exec.Command(binary, append([]string{"--config", f.cfg}, args...)...)
		var out, diagnostic bytes.Buffer
		command.Stdout, command.Stderr = &out, &diagnostic
		err := command.Run()
		if bytes.Contains(out.Bytes(), []byte("synthetic-password")) || bytes.Contains(diagnostic.Bytes(), []byte("synthetic-password")) {
			t.Fatal("password escaped to process output")
		}
		if err != nil {
			err = fmt.Errorf("%w: %s", err, diagnostic.String())
		}
		return out.Bytes(), err
	}
	cmd := rootCmd()
	var output bytes.Buffer
	cmd.SetOut(&output)
	cmd.SetErr(&output)
	cmd.SetArgs(append([]string{"--config", f.cfg}, args...))
	err := cmd.Execute()
	if bytes.Contains(output.Bytes(), []byte("synthetic-password")) {
		t.Fatal("password escaped to stdout")
	}
	return output.Bytes(), err
}

func (f recoveryCLIFixture) prepare(t *testing.T, extra ...string) sqlite.RecoveryPreview {
	t.Helper()
	args := append([]string{"backup", "recovery", "prepare", "--archive", f.archive, "--identity-file", f.identity}, extra...)
	out, err := f.run(t, args...)
	recoveryMust(t, err)
	var preview sqlite.RecoveryPreview
	recoveryMust(t, json.Unmarshal(out, &preview))
	if preview.Operation.State != "prepared" || len(preview.Catalog.Artifacts) == 0 {
		t.Fatal("missing immutable preview")
	}
	return preview
}

func TestRecoveryCLISourceFreeLifecycle(t *testing.T) {
	f := seedRecoveryCLI(t)
	p := f.prepare(t)
	id := p.Operation.ID
	if _, err := f.run(t, "backup", "recovery", "export", id, "--artifact", p.Catalog.Artifacts[0].ID, "--output", filepath.Join(f.root, "hidden.tar")); err == nil {
		t.Fatal("exported before commit")
	}
	if _, err := f.run(t, "backup", "recovery", "commit", id, "--revision", "2", "--confirm-preview", strings.Repeat("0", 64)); err == nil {
		t.Fatal("accepted wrong preview")
	}
	_, err := f.run(t, "backup", "recovery", "commit", id, "--revision", "2", "--confirm-preview", p.Operation.PreviewDigest)
	recoveryMust(t, err)
	duplicate, err := f.run(t, "backup", "recovery", "prepare", "--archive", f.archive, "--identity-file", f.identity)
	if err == nil || !bytes.Contains(duplicate, []byte(id)) {
		t.Fatal("repeat import did not identify existing outcome")
	}
	_, err = f.run(t, "key", "rotate", "--confirm")
	recoveryMust(t, err)
	for _, artifact := range p.Catalog.Artifacts {
		output := filepath.Join(f.root, artifact.ID+".tar")
		_, err = f.run(t, "backup", "recovery", "export", id, "--artifact", artifact.ID, "--output", output)
		recoveryMust(t, err)
		file, err := os.Open(output)
		recoveryMust(t, err)
		recoveryMust(t, fsperm.CheckPrivateFile(file))
		reader := tar.NewReader(file)
		entries := map[string][]byte{}
		for {
			header, err := reader.Next()
			if err == io.EOF {
				break
			}
			recoveryMust(t, err)
			body, err := io.ReadAll(reader)
			recoveryMust(t, err)
			entries[header.Name] = body
		}
		recoveryMust(t, file.Close())
		name := "payload.rsc"
		if artifact.Kind == "binary" {
			name = "payload.backup"
			if string(entries["password.txt"]) != "synthetic-password" {
				t.Fatal("wrong password binding")
			}
		}
		hash := sha256.Sum256(entries[name])
		if hex.EncodeToString(hash[:]) != artifact.SHA256 || int64(len(entries[name])) != artifact.Bytes {
			t.Fatal("wrong recovered payload")
		}
		if !bytes.Contains(entries["metadata.json"], []byte("source-router")) {
			t.Fatal("missing provenance")
		}
		if _, err := f.run(t, "backup", "recovery", "export", id, "--artifact", artifact.ID, "--output", output); err == nil {
			t.Fatal("overwrote export")
		}
	}
	if _, err := f.run(t, "backup", "recovery", "delete", id, "--revision", "3", "--confirm-operation", id); err == nil {
		t.Fatal("deleted protected recovery")
	}
	if _, err := f.run(t, "backup", "recovery", "unprotect", id, "--revision", "3"); err == nil {
		t.Fatal("unprotected without confirmation")
	}
	_, err = f.run(t, "backup", "recovery", "unprotect", id, "--revision", "3", "--confirm-operation", id)
	recoveryMust(t, err)
	_, err = f.run(t, "backup", "recovery", "delete", id, "--revision", "4", "--confirm-operation", id)
	recoveryMust(t, err)
	if _, err := f.run(t, "backup", "recovery", "prepare", "--archive", f.archive, "--identity-file", f.identity); err == nil {
		t.Fatal("implicitly resurrected deleted collection")
	}
	next := f.prepare(t, "--previous-operation", id)
	if next.Operation.Generation != 2 {
		t.Fatal("missing explicit generation")
	}
	_, err = f.run(t, "backup", "recovery", "cancel", next.Operation.ID, "--revision", "2", "--confirm-operation", next.Operation.ID)
	recoveryMust(t, err)
	st, err := sqlite.Open(filepath.Join(f.data, "gonetik.db"))
	recoveryMust(t, err)
	defer st.Close()
	devices, err := st.ListDevices(context.Background())
	recoveryMust(t, err)
	if len(devices) != 0 {
		t.Fatal("recovery changed live inventory")
	}
	db, err := sql.Open("sqlite", filepath.Join(f.data, "gonetik.db"))
	recoveryMust(t, err)
	defer db.Close()
	for _, table := range []string{"config_snapshots", "binary_backups", "job_definitions", "job_runs", "notification_settings"} {
		var count int
		recoveryMust(t, db.QueryRow("SELECT count(*) FROM "+table).Scan(&count))
		if count != 0 {
			t.Fatal("recovery changed live state", table)
		}
	}
}

func TestRecoveryCLIAbandonedPreparationAndConfirmation(t *testing.T) {
	f := seedRecoveryCLI(t)
	p := f.prepare(t)
	st, _, storage, err := openRecovery(context.Background(), f.cfg, false)
	recoveryMust(t, err)
	ctx, release, err := st.AcquireRecovery(context.Background())
	recoveryMust(t, err)
	id, err := st.CreateRecoveryOperation(ctx)
	recoveryMust(t, err)
	_, _, err = storage.StageMeasured(ctx, id, 1, strings.NewReader("partial"), 7, 1024)
	recoveryMust(t, err)
	release()
	recoveryMust(t, st.Close())
	// A new process-style command sees the orphan and reconciles it before preparation.
	_, _ = f.run(t, "backup", "recovery", "prepare", "--archive", f.archive, "--identity-file", f.identity)
	out, err := f.run(t, "backup", "recovery", "status", id)
	recoveryMust(t, err)
	var state struct{ Operation sqlite.RecoveryOperation }
	recoveryMust(t, json.Unmarshal(out, &state))
	if state.Operation.State != "failed" {
		t.Fatal("abandoned preparation survived")
	}
	page, err := f.run(t, "backup", "recovery", "list", "--limit", "1")
	recoveryMust(t, err)
	var ids []string
	recoveryMust(t, json.Unmarshal(page, &ids))
	if len(ids) != 1 {
		t.Fatal("invalid bounded status page")
	}
	page, err = f.run(t, "backup", "recovery", "list", "--after", ids[0], "--limit", "1")
	recoveryMust(t, err)
	var next []string
	recoveryMust(t, json.Unmarshal(page, &next))
	if len(next) != 1 || next[0] <= ids[0] {
		t.Fatal("invalid status continuation")
	}
	_, err = f.run(t, "backup", "recovery", "cancel", p.Operation.ID, "--revision", strconv.FormatInt(p.Operation.Revision+1, 10), "--confirm-operation", p.Operation.ID)
	if err == nil {
		t.Fatal("accepted stale revision")
	}
}

func TestRecoveryCLIIdentityAndOutputFailures(t *testing.T) {
	f := seedRecoveryCLI(t)
	bad := filepath.Join(f.root, "bad-identity.txt")
	recoveryMust(t, os.WriteFile(bad, []byte("private-parser-input-must-stay-private"), 0600))
	out, err := f.run(t, "backup", "recovery", "prepare", "--archive", f.archive, "--identity-file", bad)
	if err == nil || strings.Contains(err.Error(), "private-parser-input") || bytes.Contains(out, []byte("private-parser-input")) {
		t.Fatal("unsafe identity parsing")
	}
	if _, err := os.Stat(f.data); !os.IsNotExist(err) {
		t.Fatal("created destination before identity validation")
	}
	if runtime.GOOS != "windows" {
		recoveryMust(t, os.Chmod(f.identity, 0644))
		if _, err := f.run(t, "backup", "recovery", "prepare", "--archive", f.archive, "--identity-file", f.identity); err == nil {
			t.Fatal("accepted exposed identity")
		}
		recoveryMust(t, os.Chmod(f.identity, 0600))
	}
	p := f.prepare(t)
	_, err = f.run(t, "backup", "recovery", "commit", p.Operation.ID, "--revision", "2", "--confirm-preview", p.Operation.PreviewDigest)
	recoveryMust(t, err)
	a := p.Catalog.Artifacts[0]
	// Corrupt only the test-owned ciphertext and ensure no plaintext output appears.
	blobPath := filepath.Join(f.data, "recovery", "blobs", a.BlobID[:2], a.BlobID+".age")
	data, err := os.ReadFile(blobPath)
	recoveryMust(t, err)
	data[len(data)-1] ^= 1
	recoveryMust(t, os.WriteFile(blobPath, data, 0600))
	output := filepath.Join(f.root, "corrupt.tar")
	if _, err := f.run(t, "backup", "recovery", "export", p.Operation.ID, "--artifact", a.ID, "--output", output); err == nil {
		t.Fatal("exported corrupt ciphertext")
	}
	if _, err := os.Stat(output); !os.IsNotExist(err) {
		t.Fatal("published partial plaintext")
	}
	work, err := filepath.Glob(filepath.Join(f.root, ".gonetik-recovery-export-*"))
	recoveryMust(t, err)
	if len(work) != 0 {
		t.Fatal("left plaintext workspace")
	}
}

func TestRecoveryCLIAssociationAndSourceProvenance(t *testing.T) {
	f := seedRecoveryCLI(t)
	original := f.prepare(t)
	st, _, _, err := openRecovery(context.Background(), f.cfg, false)
	recoveryMust(t, err)
	targetID, err := st.CreateDevice(context.Background(), domain.Device{Name: "replacement", Address: "192.0.2.2"})
	recoveryMust(t, err)
	target, err := st.GetDevice(context.Background(), targetID)
	recoveryMust(t, err)
	recoveryMust(t, st.Close())
	plan := []recoveryAssociationInput{{OriginalID: original.Catalog.Devices[0].OriginalID, InstanceID: original.Catalog.Devices[0].InstanceID, Target: sqlite.RecoveryAssociation{DeviceID: targetID, InstanceID: target.InstanceID, MismatchAcknowledged: true}}}
	encoded, err := json.Marshal(plan)
	recoveryMust(t, err)
	planPath := filepath.Join(f.root, "associations.json")
	recoveryMust(t, os.WriteFile(planPath, encoded, 0600))
	sourceFlags := []string{"--source-endpoint", "https://storage.example.test", "--source-region", "local", "--source-bucket", "recovery", "--source-key", "exact/key.tar.age", "--source-version", "immutable-v1"}
	p := f.prepare(t, append([]string{"--associations", planPath}, sourceFlags...)...)
	st, _, _, err = openRecovery(context.Background(), f.cfg, false)
	recoveryMust(t, err)
	recoveryMust(t, st.DeleteDevice(context.Background(), targetID))
	_, err = st.CreateDevice(context.Background(), domain.Device{Name: "replacement", Address: "192.0.2.2"})
	recoveryMust(t, err)
	recoveryMust(t, st.Close())
	if _, err := f.run(t, "backup", "recovery", "commit", p.Operation.ID, "--revision", "2", "--confirm-preview", p.Operation.PreviewDigest); err == nil {
		t.Fatal("accepted replaced association target")
	}
	_, err = f.run(t, "backup", "recovery", "commit", original.Operation.ID, "--revision", "2", "--confirm-preview", original.Operation.PreviewDigest)
	recoveryMust(t, err)
	args := append([]string{"backup", "recovery", "prepare", "--archive", f.archive, "--identity-file", f.identity}, sourceFlags...)
	out, err := f.run(t, args...)
	if err == nil {
		t.Fatal("expected existing-outcome diagnostic")
	}
	var collection sqlite.RecoveryCollection
	recoveryMust(t, json.Unmarshal(out, &collection))
	found := false
	for _, source := range collection.Sources {
		if source.Version == "immutable-v1" && source.Kind == "s3-asserted" {
			found = true
		}
	}
	if len(collection.Sources) != 2 || !found {
		t.Fatal("lost asserted exact source", collection.Sources)
	}
}
