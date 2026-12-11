package recoveryexport

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/BlackVS/gonetik/internal/config"
	"github.com/BlackVS/gonetik/internal/secret"
)

func capturePlanFixture(t *testing.T) InstancePlanOptions {
	t.Helper()
	dir := captureCheckFixture(t)
	executable := filepath.Join(t.TempDir(), "producer")
	require(t, os.WriteFile(executable, []byte("synthetic executable"), 0700))
	cfg, err := config.LoadForBackupAlertStatus("")
	require(t, err)
	cfg.DataDir = dir
	return InstancePlanOptions{Config: *cfg, Executable: executable, Limits: DefaultInstanceInventoryLimits()}
}

func planFile(t *testing.T, path string) {
	t.Helper()
	require(t, os.MkdirAll(filepath.Dir(path), 0700))
	require(t, os.WriteFile(path, []byte("private synthetic content"), 0600))
}

func TestInstanceCapturePlan(t *testing.T) {
	options := capturePlanFixture(t)
	path := filepath.Join(options.Config.DataDir, "deployment", "service.conf")
	planFile(t, path)
	options.Dependencies = []InstanceDependency{{Name: "service", Path: path}}
	before, err := os.ReadFile(options.Config.DBPath())
	require(t, err)
	plan, err := PlanInstanceCapture(t.Context(), options)
	require(t, err)
	if plan.Scope != "capture-inventory" || !instanceHex(plan.ExecutableSHA256, 64) || len(plan.PendingChecks) != 3 {
		t.Fatalf("invalid plan: %+v", plan)
	}
	found := map[string]string{}
	for _, entry := range plan.Entries {
		found[entry.Logical] = entry.Method
	}
	for logical, method := range map[string]string{"state/database": "sqlite-snapshot", "state/master-key": "copy", "software/gonetik": "copy", "deployment/dependencies/service": "copy", "deployment/config.json": "generate-effective-config"} {
		if found[logical] != method {
			t.Fatalf("missing %s with method %s", logical, method)
		}
	}
	raw, err := json.Marshal(plan)
	require(t, err)
	if bytes.Contains(raw, []byte("private synthetic content")) || bytes.Contains(raw, []byte("synthetic executable")) {
		t.Fatal("file content leaked into plan")
	}
	after, err := os.ReadFile(options.Config.DBPath())
	require(t, err)
	if !bytes.Equal(before, after) {
		t.Fatal("inventory modified application database")
	}
}

func TestInstanceCapturePlanRefusals(t *testing.T) {
	for _, name := range []string{"unknown-file", "unknown-directory", "symlink", "hardlink", "missing-tls", "entry-limit", "byte-limit", "metadata-limit", "duplicate-selection", "managed-selection", "orphan-blob", "missing-reference", "unknown-transient"} {
		t.Run(name, func(t *testing.T) {
			o := capturePlanFixture(t)
			dir := o.Config.DataDir
			switch name {
			case "unknown-file":
				planFile(t, filepath.Join(dir, "unknown"))
			case "unknown-directory":
				require(t, os.Mkdir(filepath.Join(dir, "unknown"), 0700))
			case "symlink":
				require(t, os.Symlink(o.Executable, filepath.Join(dir, "advisories.yaml")))
			case "hardlink":
				require(t, os.Link(o.Executable, filepath.Join(dir, "advisories.yaml")))
			case "missing-tls":
				planFile(t, filepath.Join(dir, "tls", "cert.pem"))
			case "entry-limit":
				o.Limits.Entries = 4
				planFile(t, filepath.Join(dir, "advisories.yaml"))
			case "byte-limit":
				o.Limits.SourceBytes = 1
			case "metadata-limit":
				o.Limits.MetadataBytes = 1
			case "duplicate-selection":
				o.Dependencies = []InstanceDependency{{Name: "duplicate", Path: o.Executable}}
			case "managed-selection":
				o.Dependencies = []InstanceDependency{{Name: "database", Path: o.Config.DBPath()}}
			case "orphan-blob":
				planFile(t, filepath.Join(dir, "blobs", "aa", strings.Repeat("a", 32)+".age"))
			case "missing-reference":
				mutateCaptureCheck(t, dir, `INSERT INTO devices(id,name,address,created_at,updated_at) VALUES(123,'fixture','192.0.2.1','now','now'); INSERT INTO binary_backups(device_id,blob_id,size_bytes,os_version,taken_at,sha256,backup_password_ref) VALUES(123,'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',1,'test','now','test','test')`)
			case "unknown-transient":
				planFile(t, filepath.Join(dir, ".gonetik-captures-v1", "capture-"+strings.Repeat("a", 32), "unknown"))
			}
			plan, err := PlanInstanceCapture(t.Context(), o)
			if err == nil || plan.Format != "" {
				t.Fatalf("unsafe plan accepted: %+v %v", plan, err)
			}
		})
	}
}

func TestInstanceCapturePlanOwnedRemnants(t *testing.T) {
	o := capturePlanFixture(t)
	id := strings.Repeat("a", 32)
	mutateCaptureCheck(t, o.Config.DataDir, "INSERT INTO binary_blob_deletions(blob_id) VALUES('"+id+"')")
	blob := filepath.Join(o.Config.DataDir, "blobs", "aa", id+".age")
	planFile(t, blob)
	pin := filepath.Join(o.Config.DataDir, ".gonetik-captures-v1", "capture-"+id, "blob-"+id+".age")
	require(t, os.MkdirAll(filepath.Dir(pin), 0700))
	require(t, os.Link(blob, pin))
	plan, err := PlanInstanceCapture(t.Context(), o)
	require(t, err)
	var excluded bool
	for _, entry := range plan.Entries {
		if entry.Source == pin && entry.Method == "exclude-transient" {
			excluded = true
		}
	}
	if !excluded {
		t.Fatal("validated transient pin was not excluded")
	}
	if _, err = os.Stat(pin); err != nil {
		t.Fatal("inventory removed transient file")
	}
}

func TestInstanceCapturePlanCancellation(t *testing.T) {
	o := capturePlanFixture(t)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := PlanInstanceCapture(ctx, o); err == nil {
		t.Fatal("cancelled plan succeeded")
	}
}

func TestInstanceCapturePlanExternalCopies(t *testing.T) {
	for _, phase := range []string{"sealed", "transferring", "reconciliation_required", "verified", "abandoned"} {
		t.Run(phase, func(t *testing.T) {
			o := capturePlanFixture(t)
			id := strings.Repeat("c", 32)
			closed := "0"
			if phase == "abandoned" {
				closed = "1"
			}
			mutateCaptureCheck(t, o.Config.DataDir, "INSERT INTO external_copies(run_id,device_id,definition_id,destination_id,operation_id,intent,phase,remote_started,capture_receipt,closed) VALUES(1,1,1,1,'"+id+"','{}','"+phase+"',1,'{}',"+closed+")")
			root := filepath.Join(o.Config.DataDir+"-external-copies", id)
			t.Cleanup(func() { os.RemoveAll(o.Config.DataDir + "-external-copies") })
			if _, err := PlanInstanceCapture(t.Context(), o); (err == nil) != (phase == "abandoned") {
				t.Fatalf("missing transfer journal result: %v", err)
			}
			for _, name := range []string{"transfer.sqlite", "transfer.sqlite.multipart", "transfer.sqlite-wal", "transfer.sqlite.multipart-journal", "transfer.sqlite-shm", "archive.tar.age.partial"} {
				planFile(t, filepath.Join(root, name))
			}
			_, err := PlanInstanceCapture(t.Context(), o)
			needsArchive := phase == "sealed" || phase == "transferring"
			if (err != nil) != needsArchive {
				t.Fatalf("archive requirement mismatch: %v", err)
			}
			planFile(t, filepath.Join(root, "archive.tar.age"))
			plan, err := PlanInstanceCapture(t.Context(), o)
			require(t, err)
			methods := map[string]string{}
			for _, entry := range plan.Entries {
				methods[filepath.Base(entry.Source)] = entry.Method
			}
			for name, method := range map[string]string{"transfer.sqlite": "sqlite-snapshot", "transfer.sqlite.multipart": "sqlite-snapshot", "transfer.sqlite-wal": "sqlite-snapshot-input", "transfer.sqlite.multipart-journal": "sqlite-snapshot-input", "transfer.sqlite-shm": "exclude-coordination", "archive.tar.age": "copy"} {
				if methods[name] != method {
					t.Fatalf("incorrect method for %s: %s", name, methods[name])
				}
			}
		})
	}
}

func TestInstanceCapturePlanRecoveryPayloads(t *testing.T) {
	for _, state := range []string{"prepared", "committed", "cleaning", "deleted"} {
		t.Run(state, func(t *testing.T) {
			o := capturePlanFixture(t)
			id := strings.Repeat("d", 32)
			mutateCaptureCheck(t, o.Config.DataDir, "INSERT INTO recovery_operations(id,state,intent_digest,generation,archive_digest,archive_bytes,preview_digest,created_at,updated_at) VALUES('"+id+"','"+state+"','"+strings.Repeat("1", 64)+"',1,'"+strings.Repeat("2", 64)+"',1,'"+strings.Repeat("3", 64)+"','now','now'); INSERT INTO recovery_files(blob_id,operation_id,state,bytes,sha256) VALUES('"+id+"','"+id+"','staged',1,'"+strings.Repeat("4", 64)+"')")
			_, err := PlanInstanceCapture(t.Context(), o)
			if (err != nil) != (state == "prepared" || state == "committed") {
				t.Fatalf("payload requirement mismatch: %v", err)
			}
			path := filepath.Join(o.Config.DataDir, "recovery", "blobs", "dd", id+".age")
			planFile(t, path)
			planFile(t, path+".tmp")
			_, err = PlanInstanceCapture(t.Context(), o)
			require(t, err)
		})
	}
}

func TestInstanceCapturePlanPublishedArtifacts(t *testing.T) {
	o := capturePlanFixture(t)
	f := seedCertificates(t)
	o.Config.DataDir = f.dir
	key, err := os.ReadFile(o.Config.MasterKeyPath())
	require(t, err)
	box, err := secret.New(key)
	clear(key)
	require(t, err)
	sealed, err := box.Seal(bytes.Repeat([]byte{7}, 32), secret.InstanceSigningKeyAAD())
	require(t, err)
	mutate(t, f.dir, "INSERT INTO instance_signing_key(id,sealed_seed,created_at) VALUES(1,?,'now')", sealed)
	_, err = PlanInstanceCapture(t.Context(), o)
	require(t, err)
	require(t, os.Remove(filepath.Join(f.dir, "blobs", "22", privateOperation+".age")))
	if _, err = PlanInstanceCapture(t.Context(), o); err == nil || !strings.Contains(err.Error(), "required capture input is missing") {
		t.Fatalf("missing published certificate accepted: %v", err)
	}
}

func TestInstanceCapturePlanExternalRootBinding(t *testing.T) {
	o := capturePlanFixture(t)
	id := strings.Repeat("e", 32)
	mutateCaptureCheck(t, o.Config.DataDir, "INSERT INTO external_copies(run_id,device_id,definition_id,destination_id,operation_id,intent,phase,remote_started) VALUES(1,1,1,1,'"+id+"','{}','transferring',1)")
	for _, name := range []string{"transfer.sqlite", "archive.tar.age"} {
		path := filepath.Join(o.Config.DataDir, "external", id, name)
		planFile(t, path)
		o.Dependencies = append(o.Dependencies, InstanceDependency{Name: name, Path: path})
	}
	if _, err := PlanInstanceCapture(t.Context(), o); err == nil || !strings.Contains(err.Error(), "required capture input is missing") {
		t.Fatalf("deployment selections impersonated the external-copy root: %v", err)
	}
}
