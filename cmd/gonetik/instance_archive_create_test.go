package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"filippo.io/age"
	"github.com/BlackVS/gonetik/internal/recoveryexport"
	"github.com/BlackVS/gonetik/internal/secret"
)

func TestInstanceArchiveCreateStagedCommand(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("whole-service publication requires the Linux storage profile")
	}
	dir := t.TempDir()
	data := filepath.Join(dir, "instance")
	t.Setenv("GONETIK_DATA_DIR", data)
	if err := os.Mkdir(data, 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := secret.LoadOrCreate(filepath.Join(data, "master.key")); err != nil {
		t.Fatal(err)
	}
	run := func(args ...string) ([]byte, error) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		var output bytes.Buffer
		if binary := os.Getenv("GONETIK_INSTANCE_CLI_BINARY"); binary != "" {
			cmd := exec.CommandContext(ctx, binary, args...)
			cmd.Stdout = &output
			err := cmd.Run()
			return output.Bytes(), err
		}
		cmd := rootCmd()
		cmd.SetOut(&output)
		cmd.SetArgs(args)
		err := cmd.ExecuteContext(ctx)
		return output.Bytes(), err
	}
	public, err := run("instance", "signing-key", "init", "--confirm")
	if err != nil {
		t.Fatal(err)
	}
	identity, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	stage, output := filepath.Join(dir, "stage"), filepath.Join(dir, "publication")
	for _, name := range []string{stage, output} {
		if err = os.Mkdir(name, 0700); err != nil {
			t.Fatal(err)
		}
	}
	master, err := os.ReadFile(filepath.Join(data, "master.key"))
	if err != nil {
		t.Fatal(err)
	}
	database, err := os.ReadFile(filepath.Join(data, "gonetik.db"))
	if err != nil {
		t.Fatal(err)
	}
	software := []byte("synthetic executable")
	if binary := os.Getenv("GONETIK_INSTANCE_CLI_BINARY"); binary != "" {
		software, err = os.ReadFile(binary)
		if err != nil {
			t.Fatal(err)
		}
	}
	names := []string{"deployment/config.json", "software/gonetik", "state/database", "state/master-key"}
	payloads := [][]byte{[]byte(`{"fixture":true}`), software, database, master}
	m := recoveryexport.InstanceManifest{Format: "gonetik-instance", Version: 1, SnapshotID: strings.Repeat("a", 32), ServiceNamespace: strings.Repeat("b", 32), CaptureStarted: "2026-11-09T00:00:00Z", CaptureFinished: "2026-11-09T00:00:01Z", SchemaVersion: "0041_instance_signing_key", Producer: recoveryexport.InstanceProducer{Version: "fixture", Commit: strings.Repeat("c", 40), OS: "linux", Arch: "amd64", Executable: "software/gonetik"}, Roots: []recoveryexport.InstanceRoot{{Logical: "deployment", OriginalPath: "/etc/gonetik"}, {Logical: "software", OriginalPath: "/usr/local/bin"}, {Logical: "state", OriginalPath: "/var/lib/gonetik"}}, Dependencies: []string{}, Absences: []string{}}
	for i, name := range names {
		path := filepath.Join(stage, name)
		if err = os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(path, payloads[i], 0600); err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(payloads[i])
		m.Files = append(m.Files, recoveryexport.InstanceFile{Path: name, Size: int64(len(payloads[i])), SHA256: hex.EncodeToString(sum[:])})
	}
	m.Producer.SHA256 = m.Files[1].SHA256
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	manifest, private, signer := filepath.Join(dir, "manifest.json"), filepath.Join(dir, "identity.txt"), filepath.Join(dir, "public.json")
	for path, contents := range map[string][]byte{manifest: raw, private: []byte(identity.String()), signer: public} {
		if err = os.WriteFile(path, contents, 0600); err != nil {
			t.Fatal(err)
		}
	}
	args := []string{"instance", "archive", "create-staged", "--staging-dir", stage, "--manifest", manifest, "--output-dir", output, "--recipient", identity.Recipient().String(), "--archive-limit", "100663296", "--payload-limit", "67108864"}
	if body, err := run(args...); err == nil || len(body) != 0 {
		t.Fatal("creation omitted confirmation")
	}
	args = append(args, "--confirm")
	created, err := run(args...)
	if err != nil {
		t.Fatal(err)
	}
	again, err := run(args...)
	if err != nil || !bytes.Equal(created, again) {
		t.Fatal("CLI retry did not reuse publication", err)
	}
	var receipt recoveryexport.InstanceArchiveResult
	if err = json.Unmarshal(created, &receipt); err != nil {
		t.Fatal(err)
	}
	verified, err := run("instance", "archive", "verify", "--archive", receipt.Path, "--identity-file", private, "--signer-file", signer)
	if err != nil {
		t.Fatal(err)
	}
	var result recoveryexport.InstanceValidationResult
	if err = json.Unmarshal(verified, &result); err != nil || result.SHA256 != receipt.SHA256 || result.Files != 4 {
		t.Fatal("CLI writer and verifier disagree", err)
	}
	t.Logf("PASS: staged CLI created and verified %d files, %d ciphertext bytes, and reused its durable receipt on retry", result.Files, result.CiphertextBytes)
}
