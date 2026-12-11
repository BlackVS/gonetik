package main

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"filippo.io/age"
	"github.com/BlackVS/gonetik/internal/recoveryexport"
	"github.com/BlackVS/gonetik/internal/secret"
)

func runCaptureCLI(t *testing.T, args ...string) (string, error) {
	t.Helper()
	var output, diagnostic bytes.Buffer
	if binary := os.Getenv("GONETIK_INSTANCE_CLI_BINARY"); binary != "" {
		cmd := exec.Command(binary, args...)
		cmd.Stdout, cmd.Stderr = &output, &diagnostic
		err := cmd.Run()
		if err != nil {
			t.Log(diagnostic.String())
		}
		return output.String(), err
	}
	cmd := rootCmd()
	cmd.SetOut(&output)
	cmd.SetErr(&diagnostic)
	cmd.SetArgs(args)
	err := cmd.Execute()
	return output.String(), err
}

func TestInstanceCaptureCreateCLI(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("capture storage profile is Linux")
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
	identity, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	kit := t.TempDir()
	identityPath, signerPath := filepath.Join(kit, "identity.txt"), filepath.Join(kit, "signer.json")
	if err = os.WriteFile(identityPath, []byte(identity.String()), 0600); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(signerPath, []byte(public), 0600); err != nil {
		t.Fatal(err)
	}
	operation := filepath.Join(t.TempDir(), "operation")
	args := []string{"instance", "capture", "create", "--operation-dir", operation, "--recipient", identity.Recipient().String(), "--producer-commit", strings.Repeat("a", 40), "--payload-limit", "134217728", "--archive-limit", "134217728"}
	if parent := os.Getenv("GONETIK_CAPTURE_TEST_OUTPUT_PARENT"); parent != "" {
		dir, err := os.MkdirTemp(parent, "capture-cli-")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.RemoveAll(dir) })
		args = append(args, "--output-dir", filepath.Join(dir, "publication"))
	}
	if output, err := runCaptureCLI(t, args...); err == nil || output != "" {
		t.Fatal("capture accepted without confirmation")
	}
	args = append(args, "--confirm")
	output, err := runCaptureCLI(t, args...)
	if err != nil {
		t.Fatal(err)
	}
	var result recoveryexport.InstanceArchiveResult
	if err = json.Unmarshal([]byte(output), &result); err != nil || result.Path == "" {
		t.Fatalf("invalid result: %v %s", err, output)
	}
	verified, err := runCaptureCLI(t, "instance", "archive", "verify", "--archive", result.Path, "--identity-file", identityPath, "--signer-file", signerPath)
	if err != nil {
		t.Fatal(err)
	}
	var verification recoveryexport.InstanceValidationResult
	if json.Unmarshal([]byte(verified), &verification) != nil || verification.SnapshotID != result.SnapshotID {
		t.Fatal("independent CLI verification mismatch")
	}
	// Retry must be independent of the original installation and its config.
	t.Setenv("GONETIK_DATA_DIR", filepath.Join(t.TempDir(), "missing-source"))
	output, err = runCaptureCLI(t, append([]string{"--config", filepath.Join(kit, "missing-config.yaml")}, args...)...)
	if err != nil {
		t.Fatal(err)
	}
	var repeated recoveryexport.InstanceArchiveResult
	if json.Unmarshal([]byte(output), &repeated) != nil || repeated.SHA256 != result.SHA256 {
		t.Fatal("retry changed archive")
	}
	if _, err = runCaptureCLI(t, "instance", "capture", "discard-staging", "--operation-dir", operation); err == nil {
		t.Fatal("cleanup accepted without confirmation")
	}
	if _, err = runCaptureCLI(t, "instance", "capture", "discard-staging", "--operation-dir", operation, "--confirm"); err != nil {
		t.Fatal(err)
	}
	if _, err = os.Stat(result.Path); err != nil {
		t.Fatal("cleanup removed ciphertext")
	}
	t.Logf("PASS: normal capture created and independently verified %d payloads; source-free retry reused ciphertext; confirmed cleanup retained the archive", verification.Files)
}
