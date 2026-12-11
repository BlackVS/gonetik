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
	"filippo.io/age"
	"fmt"
	"github.com/BlackVS/gonetik/internal/fsperm"
	"github.com/BlackVS/gonetik/internal/recoveryexport"
	s3copy "github.com/BlackVS/gonetik/internal/storageformat"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestInstanceRecoveryStageCLI(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux recovery staging profile")
	}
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
	manifest := recoveryexport.InstanceManifest{Format: "gonetik-instance", Version: 1, SnapshotID: strings.Repeat("a", 32), ServiceNamespace: strings.Repeat("b", 32), CaptureStarted: "2026-11-08T00:00:00Z", CaptureFinished: "2026-11-08T00:00:00Z", SchemaVersion: "0041_instance_signing_key", Producer: recoveryexport.InstanceProducer{Version: "fixture", Commit: strings.Repeat("c", 40), OS: "linux", Arch: "amd64", Executable: "software/gonetik"}, Roots: []recoveryexport.InstanceRoot{{Logical: "deployment", OriginalPath: "/etc/gonetik"}, {Logical: "software", OriginalPath: "/usr/local/bin"}, {Logical: "state", OriginalPath: "/var/lib/gonetik"}}, Dependencies: []string{}, Absences: []string{}}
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

	kit, err := recoveryexport.NewInstanceRecoveryKit(s3copy.Destination{Endpoint: "https://storage.example.invalid", Region: "local", Bucket: "backups"}, identity.Recipient().String(), key.Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	kitRaw, err := json.Marshal(kit)
	if err != nil {
		t.Fatal(err)
	}
	kitPath := filepath.Join(dir, "kit.json")
	if err = os.WriteFile(kitPath, kitRaw, 0600); err != nil {
		t.Fatal(err)
	}
	operation := filepath.Join(dir, "operation")
	run := func(args ...string) (string, error) {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		defer cancel()
		if len(args) > 0 && args[0] == "instance" {
			args = append([]string{"--config", filepath.Join(dir, "missing.yaml")}, args...)
		}
		if binary := os.Getenv("GONETIK_INSTANCE_CLI_BINARY"); binary != "" {
			out, err := exec.CommandContext(ctx, binary, args...).CombinedOutput()
			return string(out), err
		}
		command := rootCmd()
		command.SetArgs(args)
		var out bytes.Buffer
		command.SetOut(&out)
		command.SetErr(&out)
		err := command.ExecuteContext(ctx)
		if err != nil {
			return out.String() + err.Error(), err
		}
		return out.String(), nil
	}
	base := []string{"instance", "recovery", "stage", "--operation-dir", operation, "--identity-file", private, "--kit", kitPath, "--archive-limit", "1048576", "--payload-limit", "1048576"}
	initial := append(append([]string{}, base...), "--archive", archive)
	if _, err = run(initial...); err == nil {
		t.Fatal("staging without confirmation")
	}
	if _, err = os.Stat(operation); !os.IsNotExist(err) {
		t.Fatal("unconfirmed operation created")
	}
	output, err := run(append(initial, "--confirm")...)
	if err != nil {
		t.Fatal(err, output)
	}
	var result recoveryexport.InstanceRecoveryStageResult
	if err = json.Unmarshal([]byte(output), &result); err != nil {
		t.Fatal(err, output)
	}
	if result.Phase != "staged" || result.Files != 4 || result.CaptureFinished != manifest.CaptureFinished || result.SchemaVersion != manifest.SchemaVersion {
		t.Fatal(result)
	}
	for i, name := range names {
		got, e := os.ReadFile(filepath.Join(result.PayloadDirectory, filepath.FromSlash(name)))
		if e != nil || !bytes.Equal(got, payloads[i]) {
			t.Fatal("payload mismatch", name, e)
		}
	}
	if _, err = os.Stat(data); !os.IsNotExist(err) {
		t.Fatal("offline staging opened configured state")
	}
	t.Setenv("GONETIK_DATA_DIR", filepath.Join(result.PayloadDirectory, "state"))
	if output, err = run("device", "list"); err == nil || !strings.Contains(output, "recovery is pending") {
		t.Fatal("staged state admitted", err, output)
	}
	if err = os.Remove(archive); err != nil {
		t.Fatal(err)
	}
	if output, err = run(append(base, "--confirm")...); err != nil {
		t.Fatal("source-free retry", err, output)
	}
	cleanup := []string{"instance", "recovery", "discard-staging", "--operation-dir", operation}
	if _, err = run(cleanup...); err == nil {
		t.Fatal("unconfirmed deletion")
	}
	if output, err = run(append(cleanup, "--confirm")...); err != nil {
		t.Fatal(err, output)
	}
	if _, err = os.Stat(filepath.Join(result.PayloadDirectory, "state/master-key")); !os.IsNotExist(err) {
		t.Fatal("plaintext retained")
	}
	if output, err = run(append(base, "--confirm")...); err != nil {
		t.Fatal("restage", err, output)
	}
	t.Log("PASS: normal CLI verifies and stages without service configuration, refuses ordinary startup, retries without the source, and requires confirmation for plaintext cleanup")
}
