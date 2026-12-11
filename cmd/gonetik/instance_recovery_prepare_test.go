package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"filippo.io/age"
	"github.com/BlackVS/gonetik/internal/recoveryexport"
	"github.com/BlackVS/gonetik/internal/secret"
	s3copy "github.com/BlackVS/gonetik/internal/storageformat"
)

func TestInstanceRecoveryPrepareCLI(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux recovery profile")
	}
	data := t.TempDir()
	t.Setenv("GONETIK_DATA_DIR", data)
	if _, err := secret.LoadOrCreate(filepath.Join(data, "master.key")); err != nil {
		t.Fatal(err)
	}
	public, err := runCaptureCLI(t, "instance", "signing-key", "init", "--confirm")
	if err != nil {
		t.Fatal(err)
	}
	signer, err := recoveryexport.ParseInstanceSigningPublicKey([]byte(public))
	if err != nil {
		t.Fatal(err)
	}
	identity, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	parent := t.TempDir()
	if err = os.Chmod(parent, 0700); err != nil {
		t.Fatal(err)
	}
	identityPath := filepath.Join(parent, "identity.txt")
	if err = os.WriteFile(identityPath, []byte(identity.String()), 0600); err != nil {
		t.Fatal(err)
	}
	kit, err := recoveryexport.NewInstanceRecoveryKit(s3copy.Destination{Endpoint: "https://storage.example.invalid", Region: "local", Bucket: "backups"}, identity.Recipient().String(), signer)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(kit)
	if err != nil {
		t.Fatal(err)
	}
	kitPath := filepath.Join(parent, "kit.json")
	if err = os.WriteFile(kitPath, raw, 0600); err != nil {
		t.Fatal(err)
	}
	output, err := runCaptureCLI(t, "instance", "capture", "create", "--operation-dir", filepath.Join(parent, "capture"), "--recipient", identity.Recipient().String(), "--producer-commit", strings.Repeat("a", 40), "--payload-limit", "134217728", "--archive-limit", "134217728", "--confirm")
	if err != nil {
		t.Fatal(err)
	}
	var archive recoveryexport.InstanceArchiveResult
	if err = json.Unmarshal([]byte(output), &archive); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GONETIK_DATA_DIR", filepath.Join(parent, "unused-host-state"))
	prefix := []string{"--config", filepath.Join(parent, "absent.yaml"), "instance", "recovery"}
	operation := filepath.Join(parent, "recovery")
	credentials := []string{"--operation-dir", operation, "--identity-file", identityPath, "--kit", kitPath, "--payload-limit", "134217728", "--archive-limit", "134217728"}
	stage := append(append(append([]string{}, prefix...), "stage"), credentials...)
	stage = append(stage, "--archive", archive.Path, "--confirm")
	if _, err = runCaptureCLI(t, stage...); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(parent, "installation")
	prepare := append(append(append([]string{}, prefix...), "prepare"), credentials...)
	prepare = append(prepare, "--target", target)
	if output, err = runCaptureCLI(t, prepare...); err == nil || output != "" {
		t.Fatal("preparation accepted without confirmation")
	}
	if _, err = os.Stat(filepath.Join(operation, "working")); !os.IsNotExist(err) {
		t.Fatal("unconfirmed working tree created")
	}
	prepare = append(prepare, "--confirm")
	output, err = runCaptureCLI(t, prepare...)
	if err != nil {
		t.Fatal(err)
	}
	var first, second recoveryexport.InstancePreparationResult
	if err = json.Unmarshal([]byte(output), &first); err != nil || first.Phase != "prepared" || first.SnapshotID != archive.SnapshotID {
		t.Fatal(err, output)
	}
	output, err = runCaptureCLI(t, prepare...)
	if err != nil {
		t.Fatal(err)
	}
	if err = json.Unmarshal([]byte(output), &second); err != nil || !reflect.DeepEqual(first, second) {
		t.Fatal("replay differs", err)
	}
	// A step stopped by its deadline names the deadline, not the read it cut
	// short, and leaves the operation able to continue.
	expired := func(step []string) {
		t.Helper()
		_, e := runCaptureCLI(t, append(append([]string{}, step...), "--deadline", "1ns")...)
		if e == nil || os.Getenv("GONETIK_INSTANCE_CLI_BINARY") == "" && !strings.Contains(e.Error(), "--deadline of 1ns") {
			t.Fatal("an expired deadline is not reported as one", step[len(prefix)], e)
		}
	}
	validate := append(append(append([]string{}, prefix...), "validate"), credentials...)
	expired(validate)
	output, err = runCaptureCLI(t, validate...)
	if err != nil {
		t.Fatal(err)
	}
	var validation recoveryexport.InstallationValidationReport
	if err = json.Unmarshal([]byte(output), &validation); err != nil || validation.Phase != "validated_offline" || validation.SnapshotID != first.SnapshotID || validation.Secrets.SigningKeys != 1 {
		t.Fatal("invalid complete validation report", err, output)
	}
	for _, path := range []string{target, filepath.Join(parent, "unused-host-state")} {
		if _, err = os.Stat(path); !os.IsNotExist(err) {
			t.Fatal("unexpected host/target mutation", path)
		}
	}
	t.Setenv("GONETIK_DATA_DIR", filepath.Join(first.WorkingDirectory, "data"))
	if _, err = runCaptureCLI(t, "device", "list"); err == nil {
		t.Fatal("prepared installation admitted before activation")
	}
	publish := append(append(append([]string{}, prefix...), "publish"), credentials...)
	if output, err = runCaptureCLI(t, publish...); err == nil || output != "" {
		t.Fatal("publication accepted without confirmation")
	}
	publish = append(publish, "--confirm")
	expired(publish)
	if _, err = runCaptureCLI(t, publish...); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GONETIK_DATA_DIR", filepath.Join(target, "data"))
	if _, err = runCaptureCLI(t, "device", "list"); err == nil {
		t.Fatal("published data admitted before activation")
	}
	passwordFile := filepath.Join(parent, "password.txt")
	if err = os.WriteFile(passwordFile, []byte("synthetic-recovery-password\n"), 0600); err != nil {
		t.Fatal(err)
	}
	activate := append(append(append([]string{}, prefix...), "activate"), credentials...)
	activate = append(activate, "--confirm", "--bootstrap-user", "recovery-admin", "--password-file", passwordFile)
	if output, err = runCaptureCLI(t, activate...); err == nil || output != "" {
		t.Fatal("activation accepted without source fencing")
	}
	activate = append(activate, "--source-fenced")
	expired(activate)
	for range 2 {
		output, err = runCaptureCLI(t, activate...)
		if err != nil {
			t.Fatal(err)
		}
		var result recoveryexport.InstanceInstallationResult
		if err = json.Unmarshal([]byte(output), &result); err != nil || result.Phase != "activated" || !result.AutomaticWorkHeld {
			t.Fatal("invalid activation result", output, err)
		}
	}
	if _, err = runCaptureCLI(t, "--config", filepath.Join(target, "deployment/config.json"), "device", "list"); err != nil {
		t.Fatal("activated installation inaccessible", err)
	}
	if _, err = os.Stat(filepath.Join(parent, "unused-host-state")); !os.IsNotExist(err) {
		t.Fatal("offline commands touched host state")
	}
	t.Log("PASS: capture through authenticated staging, preparation, validation, no-overwrite publication and explicit activation; quarantine, confirmation, fencing and replay verified")
}
