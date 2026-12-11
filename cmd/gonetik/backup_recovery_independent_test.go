package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// independentRecoveryDownload exercises the external AWS CLI, not Gonetik's
// S3 transport. The optional Python entry point supports an isolated venv.
func independentRecoveryDownload(t *testing.T, dir string, payload []byte) string {
	t.Helper()
	cli, python := os.Getenv("GONETIK_RECOVERY_AWS_CLI"), os.Getenv("GONETIK_RECOVERY_AWS_PYTHON")
	if cli == "" && python == "" {
		t.Fatal("independent client was not supplied")
	}
	const key = "archives/recovery.tar.age"
	var pages, downloads atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || !strings.Contains(r.Header.Get("Authorization"), "Credential=fixture/") {
			t.Error("independent client did not sign the expected read")
			http.Error(w, "refused", 403)
			return
		}
		if r.URL.Query().Has("versions") {
			pages.Add(1)
			w.Header().Set("Content-Type", "application/xml")
			marker := r.URL.Query().Get("version-id-marker")
			if marker == "" {
				fmt.Fprintf(w, `<ListVersionsResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Name>fixture</Name><IsTruncated>true</IsTruncated><NextKeyMarker>%s</NextKeyMarker><NextVersionIdMarker>newer-corrupt</NextVersionIdMarker><Version><Key>%s</Key><VersionId>newer-corrupt</VersionId><IsLatest>true</IsLatest><Size>5</Size></Version></ListVersionsResult>`, key, key)
			} else if marker == "newer-corrupt" && r.URL.Query().Get("key-marker") == key {
				fmt.Fprintf(w, `<ListVersionsResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Name>fixture</Name><IsTruncated>false</IsTruncated><Version><Key>%s</Key><VersionId>retained-good</VersionId><IsLatest>false</IsLatest><Size>%d</Size></Version></ListVersionsResult>`, key, len(payload))
			} else {
				t.Error("pagination cursor lost")
				http.Error(w, "bad cursor", 400)
			}
			return
		}
		if r.URL.Path != "/fixture/"+key {
			t.Error("wrong key")
			http.Error(w, "wrong key", 404)
			return
		}
		version := r.URL.Query().Get("versionId")
		if version != "retained-good" && version != "interrupted" {
			t.Error("download was not version-pinned")
			http.Error(w, "bad version", 400)
			return
		}
		downloads.Add(1)
		w.Header().Set("Content-Length", fmt.Sprint(len(payload)))
		w.Header().Set("X-Amz-Version-Id", version)
		if version == "interrupted" {
			_, _ = w.Write(payload[:len(payload)/2])
			return
		}
		_, _ = w.Write(payload)
	}))
	defer server.Close()
	ca := filepath.Join(dir, "independent-ca.pem")
	recoveryMust(t, os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600))
	config, credentials := filepath.Join(dir, "aws-config"), filepath.Join(dir, "aws-credentials")
	recoveryMust(t, os.WriteFile(config, []byte("[default]\ns3 =\n    addressing_style = path\n"), 0600))
	recoveryMust(t, os.WriteFile(credentials, nil, 0600))
	run := func(args ...string) ([]byte, error) {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		defer cancel()
		all := append([]string{"--endpoint-url", server.URL, "--region", "us-east-1", "--ca-bundle", ca, "--output", "json", "s3api"}, args...)
		binary := cli
		if python != "" {
			binary = python
			all = append([]string{"-m", "awscli"}, all...)
		}
		cmd := exec.CommandContext(ctx, binary, all...)
		// Keep only OS/process necessities; no real cloud identity, profile or proxy.
		for _, name := range []string{"PATH", "SystemRoot", "WINDIR", "TEMP", "TMP", "HOME"} {
			if value := os.Getenv(name); value != "" {
				cmd.Env = append(cmd.Env, name+"="+value)
			}
		}
		cmd.Env = append(cmd.Env, "AWS_ACCESS_KEY_ID=fixture", "AWS_SECRET_ACCESS_KEY=synthetic-only", "AWS_EC2_METADATA_DISABLED=true", "AWS_MAX_ATTEMPTS=1", "AWS_CONFIG_FILE="+config, "AWS_SHARED_CREDENTIALS_FILE="+credentials, "AWS_PAGER=")
		return cmd.CombinedOutput()
	}
	output, err := run("list-object-versions", "--bucket", "fixture", "--prefix", key, "--page-size", "1")
	if err != nil {
		t.Fatalf("independent listing: %v: %s", err, output)
	}
	var listing struct {
		Versions []struct{ Key, VersionID string }
	}
	recoveryMust(t, json.Unmarshal(output, &listing))
	if len(listing.Versions) != 2 || pages.Load() != 2 || listing.Versions[1].VersionID != "retained-good" {
		t.Fatalf("pagination did not preserve the retained version: %s", output)
	}
	target := filepath.Join(dir, "independent-download.tar.age")
	output, err = run("get-object", "--bucket", "fixture", "--key", key, "--version-id", "retained-good", target)
	if err != nil {
		t.Fatalf("independent download: %v: %s", err, output)
	}
	var receipt struct{ VersionID string }
	recoveryMust(t, json.Unmarshal(output, &receipt))
	actual, err := os.ReadFile(target)
	recoveryMust(t, err)
	if receipt.VersionID != "retained-good" || sha256.Sum256(actual) != sha256.Sum256(payload) {
		t.Fatal("wrong version or ciphertext downloaded")
	}
	output, err = run("get-object", "--bucket", "fixture", "--key", key, "--version-id", "interrupted", filepath.Join(dir, "interrupted.age"))
	if err == nil {
		t.Fatalf("external client accepted interrupted transfer: %s", output)
	}
	if downloads.Load() != 2 {
		t.Fatalf("unexpected GET count %d", downloads.Load())
	}
	t.Log("Independent AWS CLI followed two version-list pages, fetched the exact retained version and rejected a truncated transfer over trusted TLS")
	return target
}

func TestRecoveryCLIIndependentS3Portable(t *testing.T) {
	if os.Getenv("GONETIK_RECOVERY_AWS_CLI") == "" && os.Getenv("GONETIK_RECOVERY_AWS_PYTHON") == "" {
		t.Skip("supply an independent AWS CLI for this qualification")
	}
	f := seedRecoveryCLI(t)
	payload, err := os.ReadFile(f.archive)
	recoveryMust(t, err)
	archive := independentRecoveryDownload(t, f.root, payload)
	output, err := f.run(t, "backup", "recover", "--headless", "--confirm", "--archive", archive, "--identity-file", f.identity, "--output-dir", filepath.Join(f.root, "published-independent"))
	recoveryMust(t, err)
	var result recoverResult
	recoveryMust(t, json.Unmarshal(output, &result))
	if result.State != "committed" || result.Preview == nil || len(result.Preview.Catalog.Artifacts) != 2 {
		t.Fatalf("portable import failed: %s", output)
	}
	if bytes.Contains(output, []byte("synthetic-password")) {
		t.Fatal("secret disclosed")
	}
}
