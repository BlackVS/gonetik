package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"filippo.io/age"
	"github.com/BlackVS/gonetik/internal/capability"
	"github.com/BlackVS/gonetik/internal/edition"
	"github.com/BlackVS/gonetik/internal/jobs"
	"github.com/BlackVS/gonetik/internal/recoveryexport"
	"github.com/BlackVS/gonetik/internal/secret"
	s3copy "github.com/BlackVS/gonetik/internal/storageformat"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
)

func TestInstanceArchiveRecoveryKitExport(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("GONETIK_DATA_DIR", dir)
	key := bytes.Repeat([]byte{7}, 32)
	if err := os.WriteFile(filepath.Join(dir, "master.key"), key, 0600); err != nil {
		t.Fatal(err)
	}
	box, err := secret.New(key)
	if err != nil {
		t.Fatal(err)
	}
	st, err := sqlite.Open(filepath.Join(dir, "gonetik.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	identity, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	settings := jobs.S3DestinationSettings{Destination: s3copy.Destination{Endpoint: "https://storage.example.test", Region: "local", Bucket: "backups"}, Credentials: s3copy.Credentials{AccessKey: "writer-access", SecretKey: "writer-secret", SessionToken: "writer-session"}, Recipient: identity.Recipient().String(), AllocationBytes: 1}
	save := func(settings jobs.S3DestinationSettings) (int64, error) {
		body, err := json.Marshal(settings)
		if err != nil {
			return 0, err
		}
		return st.SaveS3Destination(context.Background(), 0, 0, "kit", "fixture", func(id int64) ([]byte, error) { return box.Seal(body, jobs.S3DestinationAAD(id)) })
	}
	id, err := save(settings)
	if err != nil {
		t.Fatal(err)
	}
	cfg := filepath.Join(dir, "config.yaml")
	if err = os.WriteFile(cfg, []byte(fmt.Sprintf("data_dir: %q\n", filepath.ToSlash(dir))), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = readInstanceRecoveryKit(context.Background(), cfg, id); err == nil {
		t.Fatal("missing signer accepted")
	}
	signer, err := st.InitializeInstanceSigningKey(context.Background(), box)
	if err != nil {
		t.Fatal(err)
	}
	missingRecipient := settings
	missingRecipient.Recipient = ""
	missingID, err := save(missingRecipient)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = readInstanceRecoveryKit(context.Background(), cfg, missingID); err == nil {
		t.Fatal("missing recipient accepted")
	}
	if err = st.Close(); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(filepath.Join(dir, "gonetik.db"))
	if err != nil {
		t.Fatal(err)
	}
	cmd := rootCmd()
	var output bytes.Buffer
	cmd.SetOut(&output)
	cmd.SetArgs([]string{"--config", cfg, "instance", "recovery-kit", "export", "--destination-id", strconv.FormatInt(id, 10)})
	if binary := os.Getenv("GONETIK_INSTANCE_CLI_BINARY"); binary != "" {
		process := exec.Command(binary, "--config", cfg, "instance", "recovery-kit", "export", "--destination-id", strconv.FormatInt(id, 10))
		process.Stdout = &output
		err = process.Run()
	} else {
		err = cmd.Execute()
	}
	if err != nil {
		t.Fatal(err)
	}
	kit, err := recoveryexport.ParseInstanceRecoveryKit(output.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	public, err := kit.PublicSigningKey()
	if err != nil || !bytes.Equal(public, signer.Public().(ed25519.PublicKey)) || kit.Recipient != settings.Recipient || kit.Destination != settings.Destination {
		t.Fatal("wrong public export")
	}
	for _, sensitive := range []string{settings.Credentials.AccessKey, settings.Credentials.SecretKey, settings.Credentials.SessionToken, identity.String()} {
		if strings.Contains(output.String(), sensitive) {
			t.Fatal("secret in kit")
		}
	}
	after, err := os.ReadFile(filepath.Join(dir, "gonetik.db"))
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("export changed database")
	}
	kitPath := filepath.Join(dir, "kit.json")
	if err = os.WriteFile(kitPath, output.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	cmd = rootCmd()
	output.Reset()
	cmd.SetOut(&output)
	cmd.SetArgs([]string{"--config", filepath.Join(dir, "missing.yaml"), "instance", "recovery-kit", "validate", "--kit", kitPath})
	if err = cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	var result struct {
		Valid           bool `json:"valid"`
		IdentityChecked bool `json:"identity_checked"`
	}
	if json.Unmarshal(output.Bytes(), &result) != nil || !result.Valid || result.IdentityChecked {
		t.Fatal("incorrect validation summary")
	}
}

func TestInstanceArchiveRecoveryKitMissingState(t *testing.T) {
	dir := t.TempDir()
	data := filepath.Join(dir, "absent-state")
	t.Setenv("GONETIK_DATA_DIR", data)
	cmd := rootCmd()
	var output bytes.Buffer
	cmd.SetOut(&output)
	cmd.SilenceErrors, cmd.SilenceUsage = true, true
	cmd.SetArgs([]string{"instance", "recovery-kit", "export", "--destination-id", "1"})
	if err := cmd.Execute(); err == nil || output.Len() != 0 {
		t.Fatal("missing state accepted or public output leaked")
	}
	if _, err := os.Stat(data); !os.IsNotExist(err) {
		t.Fatal("export created missing state")
	}
}

func TestRecoveryKitRejectsMixedSettings(t *testing.T) {
	cfg := "missing.yaml"
	for _, flags := range [][]string{{"--destination-id", "1"}, {"--endpoint", ""}, {"--region", "local"}, {"--bucket", "backups"}, {"--prefix", ""}} {
		cmd := backupRecoveryS3Cmd(&cfg, false)
		cmd.SilenceErrors, cmd.SilenceUsage = true, true
		cmd.SetArgs(append([]string{"--kit", "missing-kit.json"}, flags...))
		err := cmd.Execute()
		expected := "choose --kit"
		if !edition.Current().Capabilities.Has(capability.S3) {
			expected = "does not include storage.s3"
		}
		if err == nil || !strings.Contains(err.Error(), expected) {
			t.Fatalf("mixed flags accepted: %v", err)
		}
	}
}
