package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/BlackVS/gonetik/internal/snapshot"
)

func captureArgs(f exportFixture, output string) []string {
	args := exportArgs(f, output)
	args[1] = "capture"
	return args
}

func TestBackupCaptureCLISummaryFailurePreservesPublication(t *testing.T) {
	f := seedExportCLI(t)
	out := filepath.Join(t.TempDir(), "published.age")
	_, err := runExportCLI(context.Background(), captureArgs(f, out), brokenExportSummary{})
	if err == nil || !strings.Contains(err.Error(), "archive published") || strings.Contains(err.Error(), exportSecret) {
		t.Fatal("summary failure lost publication state or leaked writer error")
	}
	if len(readExportTar(t, out, f.identity)) != 2 {
		t.Fatal("summary failure lost valid archive")
	}
	entries, err := os.ReadDir(filepath.Join(f.source, ".gonetik-captures-v1"))
	exportRequire(t, err)
	if len(entries) != 0 {
		t.Fatal("summary failure retained capture workspace")
	}
}

func TestBackupCaptureCLIReadsLiveWAL(t *testing.T) {
	f := seedExportCLI(t)
	path := filepath.ToSlash(filepath.Join(f.source, "gonetik.db"))
	if runtime.GOOS == "windows" {
		path = "/" + path
	}
	u := url.URL{Scheme: "file", Path: path}
	u.RawQuery = "mode=rw"
	db, err := sql.Open("sqlite", u.String())
	exportRequire(t, err)
	defer db.Close()
	_, err = db.Exec("PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0")
	exportRequire(t, err)
	body := "new WAL-only configuration " + exportSecret
	sum := sha256.Sum256([]byte(body))
	_, err = db.Exec("UPDATE config_snapshots SET raw_zstd=?,canon_zstd=?,canon_sha256=? WHERE sensitive=0", snapshot.Compress(body), snapshot.Compress(body), hex.EncodeToString(sum[:]))
	exportRequire(t, err)
	info, err := os.Stat(filepath.Join(f.source, "gonetik.db-wal"))
	exportRequire(t, err)
	if info.Size() == 0 {
		t.Fatal("fixture lacks live WAL")
	}
	output := filepath.Join(t.TempDir(), "capture.age")
	args := replaceExportFlag(captureArgs(f, output), "--kind", "plain,binary")
	badConfig := filepath.Join(t.TempDir(), "invalid.yml")
	exportRequire(t, os.WriteFile(badConfig, []byte("broken: ["), 0600))
	args = append([]string{"--config", badConfig}, args...)
	var stdout bytes.Buffer
	stderr, err := runExportCLI(context.Background(), args, &stdout)
	exportRequire(t, err)
	if stderr != "" || strings.Contains(stdout.String(), exportSecret) {
		t.Fatal("secret in command output")
	}
	var summary struct {
		Output    string `json:"output"`
		Artifacts int    `json:"artifacts"`
	}
	exportRequire(t, json.Unmarshal(stdout.Bytes(), &summary))
	if summary.Output != output || summary.Artifacts != 2 {
		t.Fatal("incorrect summary")
	}
	members := readExportTar(t, output, f.identity)
	found := false
	for name, data := range members {
		if strings.HasSuffix(name, ".rsc") {
			found = true
			if string(data) != body {
				t.Fatal("capture missed WAL data")
			}
		}
	}
	if !found || !bytes.Contains(members["passwords.json"], []byte(exportSecret)) {
		t.Fatal("text or backup password missing")
	}
	stdout.Reset()
	_, err = runExportCLI(context.Background(), exportArgs(f, filepath.Join(t.TempDir(), "cold.age")), &stdout)
	if err == nil {
		t.Fatal("cold export accepted live WAL")
	}
	entries, err := os.ReadDir(filepath.Join(f.source, ".gonetik-captures-v1"))
	exportRequire(t, err)
	if len(entries) != 0 {
		t.Fatal("capture workspace retained")
	}
}

func TestBackupCaptureCLIRejectsInvalidLimitsAndCancellation(t *testing.T) {
	f := seedExportCLI(t)
	for _, flag := range []string{"--max-source-bytes", "--max-staged-output-bytes", "--max-workspace-bytes", "--max-source-entries", "--max-artifacts", "--max-metadata-bytes", "--max-wal-bytes", "--preparation-timeout", "--assembly-timeout", "--max-text-bytes", "--max-ciphertext-bytes", "cancel", "private-recipient"} {
		t.Run(flag, func(t *testing.T) {
			out := filepath.Join(t.TempDir(), "capture.age")
			args := captureArgs(f, out)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch flag {
			case "cancel":
				cancel()
			case "private-recipient":
				args = replaceExportFlag(args, "--recipient", f.identity.String())
			default:
				args = append(args, flag, "0")
			}
			var stdout bytes.Buffer
			stderr, err := runExportCLI(ctx, args, &stdout)
			if err == nil || stdout.Len() != 0 {
				t.Fatal("invalid capture succeeded")
			}
			if strings.Contains(err.Error()+stderr, f.identity.String()) {
				t.Fatal("private recipient leaked")
			}
			if _, err := os.Stat(out); !os.IsNotExist(err) {
				t.Fatal("invalid capture published output")
			}
		})
	}
}
