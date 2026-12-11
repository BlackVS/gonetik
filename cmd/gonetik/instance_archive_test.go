package main

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"filippo.io/age"
	"github.com/BlackVS/gonetik/internal/fsperm"
	"github.com/BlackVS/gonetik/internal/recoveryexport"
)

func TestInstanceArchiveCommand(t *testing.T) {
	dir := t.TempDir()
	if err := fsperm.RestrictToOwner(dir); err != nil {
		t.Fatal(err)
	}
	data := filepath.Join(dir, "unused-instance")
	t.Setenv("GONETIK_DATA_DIR", data)
	identity, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{4}, 32))
	manifest := recoveryexport.InstanceManifest{Format: "gonetik-instance", Version: 1, SnapshotID: strings.Repeat("a", 32), ServiceNamespace: strings.Repeat("b", 32), CaptureStarted: "2026-11-08T00:00:00Z", CaptureFinished: "2026-11-08T00:00:07Z", SchemaVersion: "0041_instance_signing_key", Producer: recoveryexport.InstanceProducer{Version: "fixture", Commit: strings.Repeat("c", 40), OS: "linux", Arch: "amd64", Executable: "software/gonetik"}, Roots: []recoveryexport.InstanceRoot{{Logical: "deployment", OriginalPath: "/etc/gonetik"}, {Logical: "software", OriginalPath: "/usr/local/bin"}, {Logical: "state", OriginalPath: "/var/lib/gonetik"}}, Dependencies: []string{}, Absences: []string{}}
	names := []string{"deployment/config.json", "software/gonetik", "state/database", "state/master-key"}
	payloads := [][]byte{[]byte(`{"secret":"sensitive fixture"}`), []byte("synthetic executable"), []byte("synthetic database"), bytes.Repeat([]byte{1}, 32)}
	for i, name := range names {
		sum := sha256.Sum256(payloads[i])
		digest := hex.EncodeToString(sum[:])
		manifest.Files = append(manifest.Files, recoveryexport.InstanceFile{Path: name, Size: int64(len(payloads[i])), SHA256: digest})
		if name == manifest.Producer.Executable {
			manifest.Producer.SHA256 = digest
		}
	}
	raw, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	signature := ed25519.Sign(key, append([]byte(recoveryexport.InstanceSignatureDomain), raw...))
	var ciphertext bytes.Buffer
	encrypted, err := age.Encrypt(&ciphertext, identity.Recipient())
	if err != nil {
		t.Fatal(err)
	}
	tarWriter := tar.NewWriter(encrypted)
	write := func(name string, payload []byte) {
		t.Helper()
		if err := tarWriter.WriteHeader(&tar.Header{Name: name, Mode: 0600, Size: int64(len(payload)), Typeflag: tar.TypeReg, Format: tar.FormatUSTAR}); err != nil {
			t.Fatal(err)
		}
		if _, err := tarWriter.Write(payload); err != nil {
			t.Fatal(err)
		}
	}
	write("manifest.json", raw)
	write("manifest.sig", signature)
	for index, payload := range payloads {
		write(fmt.Sprintf("payload/%06d", index), payload)
	}
	if err = tarWriter.Close(); err != nil {
		t.Fatal(err)
	}
	if err = encrypted.Close(); err != nil {
		t.Fatal(err)
	}
	archive := filepath.Join(dir, "fixture.tar.age")
	private := filepath.Join(dir, "identity.txt")
	public := filepath.Join(dir, "signer.json")
	publicJSON := fmt.Sprintf(`{"format":"gonetik-instance-signing-key","version":1,"algorithm":"Ed25519","public_key":%q}`, base64.StdEncoding.EncodeToString(key.Public().(ed25519.PublicKey)))
	for name, content := range map[string][]byte{archive: ciphertext.Bytes(), private: []byte(identity.String() + "\n"), public: []byte(publicJSON)} {
		if err = os.WriteFile(name, content, 0600); err != nil {
			t.Fatal(err)
		}
	}
	args := []string{"--config", filepath.Join(dir, "missing-config.yaml"), "instance", "archive", "verify", "--archive", archive, "--identity-file", private, "--signer-file", public}
	run := func(extra ...string) ([]byte, error) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		if binary := os.Getenv("GONETIK_INSTANCE_CLI_BINARY"); binary != "" {
			command := exec.CommandContext(ctx, binary, append(append([]string{}, args...), extra...)...)
			var out bytes.Buffer
			command.Stdout = &out
			err := command.Run()
			return out.Bytes(), err
		}
		command := rootCmd()
		command.SetArgs(append(append([]string{}, args...), extra...))
		var out bytes.Buffer
		command.SetOut(&out)
		err := command.ExecuteContext(ctx)
		return out.Bytes(), err
	}
	output, err := run()
	if err != nil {
		t.Fatal(err)
	}
	var result recoveryexport.InstanceValidationResult
	if err = json.Unmarshal(output, &result); err != nil {
		t.Fatal(err)
	}
	if result.Files != 4 || result.SnapshotID != manifest.SnapshotID || bytes.Contains(output, []byte("sensitive")) {
		t.Fatal("invalid safe result")
	}
	if !bytes.Contains(output, []byte(`"capture_started":"2026-11-08T00:00:00Z","capture_finished":"2026-11-08T00:00:07Z","schema_version":"0041_instance_signing_key"`)) {
		t.Fatalf("the command does not say when the archive was taken: %s", output)
	}
	if _, err = os.Stat(data); !os.IsNotExist(err) {
		t.Fatal("verification opened instance state")
	}
	for _, extra := range [][]string{{"--payload-limit", "1"}, {"--deadline", "0"}, {"--deadline", "2h"}, {"--signer-file", dir}} {
		if output, err = run(extra...); err == nil || len(output) != 0 {
			t.Fatal("invalid verification accepted")
		}
	}
	if os.Getenv("GONETIK_RECOVERY_AWS_CLI") != "" || os.Getenv("GONETIK_RECOVERY_AWS_PYTHON") != "" {
		downloaded := independentRecoveryDownload(t, dir, ciphertext.Bytes())
		output, err = run("--archive", downloaded)
		if err != nil || !bytes.Contains(output, []byte(manifest.SnapshotID)) {
			t.Fatalf("independent whole-service verification failed: %v %s", err, output)
		}
	}
	originalArgs := append([]string{}, args...)
	qualifyInstanceArchiveS3(t, dir, data, private, public, identity, key, manifest, raw, &ciphertext, &args, run)
	args = originalArgs
	bad := append([]byte{}, ciphertext.Bytes()...)
	bad[len(bad)-1] ^= 1
	if err = os.WriteFile(archive, bad, 0600); err != nil {
		t.Fatal(err)
	}
	if output, err = run(); err == nil || len(output) != 0 {
		t.Fatal("late authentication failure accepted")
	}
	t.Log("PASS: offline CLI verifies a signed encrypted fixture, rejects invalid input and leaves instance state absent")
}
