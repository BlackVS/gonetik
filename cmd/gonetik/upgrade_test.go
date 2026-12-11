package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/BlackVS/gonetik/internal/fsperm"
	"github.com/BlackVS/gonetik/internal/selfupdate"
)

func TestReleaseSignCommand(t *testing.T) {
	dir := t.TempDir()
	if err := fsperm.RestrictToOwner(dir); err != nil {
		t.Fatal(err)
	}
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		t.Fatal(err)
	}
	keyFile := filepath.Join(dir, "signer.pem")
	if err = os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	payload := []byte("non-executable qualification bytes")
	sum := sha256.Sum256(payload)
	manifest := selfupdate.Manifest{Schema: 1, Product: "gonetik", Edition: "full", Version: "v0.9.0", Commit: strings.Repeat("a", 40), Artifacts: []selfupdate.Artifact{{Name: "gonetik-linux-" + runtime.GOARCH, OS: "linux", Arch: runtime.GOARCH, Bytes: int64(len(payload)), SHA256: hex.EncodeToString(sum[:])}}}
	data, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	manifestFile := filepath.Join(dir, "gonetik-release.json")
	sigFile := manifestFile + ".sig"
	if err = os.WriteFile(manifestFile, data, 0600); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(dir, manifest.Artifacts[0].Name), payload, 0600); err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	cmd := releaseSignCmd()
	cmd.SetOut(&output)
	cmd.SetErr(&output)
	args := []string{"--manifest", manifestFile, "--key", keyFile, "--output", sigFile}
	cmd.SetArgs(args)
	if err = cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(output.String(), base64.StdEncoding.EncodeToString(private.Seed())) {
		t.Fatal("signing output exposed key")
	}
	if _, err = selfupdate.Verify(context.Background(), t.TempDir(), selfupdate.Source{}, dir, "v0.9.0", "v0.8.1", public); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(sigFile)
	if err != nil {
		t.Fatal(err)
	}
	cmd = releaseSignCmd()
	cmd.SetOut(&output)
	cmd.SetErr(&output)
	cmd.SetArgs(args)
	if err = cmd.Execute(); err == nil {
		t.Fatal("silently overwrote published signature")
	}
	after, err := os.ReadFile(sigFile)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("changed signature on refusal")
	}
}

func TestReleaseEmbeddedKey(t *testing.T) {
	previous := releasePublicKey
	defer func() { releasePublicKey = previous }()
	for _, value := range []string{"", "invalid", base64.StdEncoding.EncodeToString([]byte("short"))} {
		releasePublicKey = value
		if _, err := embeddedReleaseKey(); err == nil {
			t.Fatal("accepted missing or malformed embedded key")
		}
	}
	public, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	releasePublicKey = base64.StdEncoding.EncodeToString(public)
	got, err := embeddedReleaseKey()
	if err != nil || !bytes.Equal(got, public) {
		t.Fatal("embedded public key decode failed")
	}
}

func TestReleaseSignCISecret(t *testing.T) {
	dir := t.TempDir()
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		t.Fatal(err)
	}
	secret := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	const variable = "GONETIK_TEST_SIGNING_SECRET"
	publicFile := filepath.Join(dir, "public.txt")
	if err = os.WriteFile(publicFile, []byte(base64.StdEncoding.EncodeToString(public)), 0600); err != nil {
		t.Fatal(err)
	}
	payload := []byte("synthetic")
	digest := sha256.Sum256(payload)
	manifest := selfupdate.Manifest{Schema: 1, Product: "gonetik", Edition: "full", Version: "v0.9.0", Commit: strings.Repeat("b", 40), Artifacts: []selfupdate.Artifact{{Name: "gonetik-linux-amd64", OS: "linux", Arch: "amd64", Bytes: int64(len(payload)), SHA256: hex.EncodeToString(digest[:])}}}
	data, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	manifestFile := filepath.Join(dir, "gonetik-release.json")
	if err = os.WriteFile(manifestFile, data, 0600); err != nil {
		t.Fatal(err)
	}
	for _, good := range []bool{false, true} {
		t.Setenv(variable, secret)
		if !good {
			if err = os.WriteFile(publicFile, []byte(base64.StdEncoding.EncodeToString(make([]byte, 32))), 0600); err != nil {
				t.Fatal(err)
			}
		} else {
			if err = os.WriteFile(publicFile, []byte(base64.StdEncoding.EncodeToString(public)), 0600); err != nil {
				t.Fatal(err)
			}
		}
		var output bytes.Buffer
		cmd := releaseSignCmd()
		cmd.SetOut(&output)
		cmd.SetErr(&output)
		path := filepath.Join(dir, "signature")
		cmd.SetArgs([]string{"--manifest", manifestFile, "--key-env", variable, "--expected-public-key", publicFile, "--output", path})
		err = cmd.Execute()
		if (err == nil) != good {
			t.Fatalf("good=%v error=%v", good, err)
		}
		if os.Getenv(variable) != "" || strings.Contains(output.String(), "BEGIN PRIVATE KEY") || strings.Contains(output.String(), base64.StdEncoding.EncodeToString(der)) {
			t.Fatal("secret retained or printed")
		}
		if !good {
			if _, err = os.Stat(path); !os.IsNotExist(err) {
				t.Fatal("published signature for mismatched key")
			}
		}
	}
}
