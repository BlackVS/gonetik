package main

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"filippo.io/age"

	"github.com/BlackVS/gonetik/internal/blob"
	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/secret"
	"github.com/BlackVS/gonetik/internal/snapshot"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
)

const exportSecret = "CLI-SECRET-MUST-NOT-PRINT"

type exportFixture struct {
	source   string
	id       int64
	identity *age.X25519Identity
}

func exportRequire(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func seedExportCLI(t *testing.T) exportFixture {
	t.Helper()
	source := filepath.Join(t.TempDir(), "seed")
	exportRequire(t, os.Mkdir(source, 0700))
	st, err := sqlite.Open(filepath.Join(source, "gonetik.db"))
	exportRequire(t, err)
	defer st.Close()
	box, err := secret.LoadOrCreate(filepath.Join(source, "master.key"))
	exportRequire(t, err)
	bs, err := blob.New(filepath.Join(source, "blobs"), box)
	exportRequire(t, err)
	ctx := context.Background()
	id, err := st.CreateDevice(ctx, domain.Device{Name: "fixture-one", Address: "192.0.2.1"})
	exportRequire(t, err)
	id2, err := st.CreateDevice(ctx, domain.Device{Name: "fixture-two", Address: "192.0.2.2"})
	exportRequire(t, err)
	for i, device := range []int64{id, id, id2} {
		body := "# " + exportSecret + "\n/system identity set name=fixture\n"
		h := sha256.Sum256([]byte(body))
		_, err = st.InsertSnapshot(ctx, domain.ConfigSnapshot{DeviceID: device, Sensitive: i == 1, SHA256: hex.EncodeToString(h[:]), OSVersion: "7.fixture"}, snapshot.Compress(body), snapshot.Compress(body))
		exportRequire(t, err)
	}
	blobID, err := blob.NewID()
	exportRequire(t, err)
	data := []byte{0, 1, 2, 3, 255}
	_, err = bs.Put(blobID, bytes.NewReader(data))
	exportRequire(t, err)
	h := sha256.Sum256(data)
	backupID, err := st.InsertBinaryBackup(ctx, domain.BinaryBackup{DeviceID: id, BlobID: blobID, SHA256: hex.EncodeToString(h[:]), SizeBytes: int64(len(data)), OSVersion: "7.fixture"}, secret.SealedBinaryBackupPasswordRef, nil)
	exportRequire(t, err)
	sealed, err := box.Seal([]byte(exportSecret), secret.BinaryBackupPasswordAAD(backupID))
	exportRequire(t, err)
	exportRequire(t, st.SetBinaryBackupPassword(ctx, backupID, sealed))
	exportRequire(t, st.Close())
	copyDir := filepath.Join(t.TempDir(), "cold copy # %.state")
	exportRequire(t, filepath.WalkDir(source, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(source, path)
		if err != nil {
			return err
		}
		target := filepath.Join(copyDir, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0700)
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		return os.WriteFile(target, b, 0600)
	}))
	identity, err := age.GenerateX25519Identity()
	exportRequire(t, err)
	return exportFixture{source: copyDir, id: id, identity: identity}
}

func exportHashes(t *testing.T, dir string) map[string]string {
	t.Helper()
	out := map[string]string{}
	exportRequire(t, filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		h := sha256.Sum256(b)
		info, err := d.Info()
		if err != nil {
			return err
		}
		out[rel] = hex.EncodeToString(h[:]) + info.Mode().String()
		return nil
	}))
	return out
}

func exportArgs(f exportFixture, out string) []string {
	return []string{"backup", "export", "--source", f.source, "--device-id", strconv.FormatInt(f.id, 10), "--kind", "plain", "--recipient", f.identity.Recipient().String(), "--output", out}
}

func replaceExportFlag(args []string, name, value string) []string {
	args = append([]string(nil), args...)
	for i := range args {
		if args[i] == name {
			args[i+1] = value
			return args
		}
	}
	return append(args, name, value)
}
func removeExportFlag(args []string, name string) []string {
	var result []string
	for i := 0; i < len(args); i++ {
		if args[i] == name {
			i++
			continue
		}
		result = append(result, args[i])
	}
	return result
}

func runExportCLI(ctx context.Context, args []string, out io.Writer) (string, error) {
	cmd := rootCmd()
	var stderr bytes.Buffer
	cmd.SetOut(out)
	cmd.SetErr(&stderr)
	cmd.SetArgs(args)
	err := cmd.ExecuteContext(ctx)
	return stderr.String(), err
}

func readExportTar(t *testing.T, path string, identity *age.X25519Identity) map[string][]byte {
	t.Helper()
	cipher, err := os.ReadFile(path)
	exportRequire(t, err)
	reader, err := age.Decrypt(bytes.NewReader(cipher), identity)
	exportRequire(t, err)
	plain, err := io.ReadAll(reader)
	exportRequire(t, err)
	tr := tar.NewReader(bytes.NewReader(plain))
	members := map[string][]byte{}
	for {
		header, err := tr.Next()
		if err == io.EOF {
			break
		}
		exportRequire(t, err)
		data, err := io.ReadAll(tr)
		exportRequire(t, err)
		members[header.Name] = data
	}
	return members
}

func TestBackupExportCLIReadbackAndConfigIsolation(t *testing.T) {
	f := seedExportCLI(t)
	before := exportHashes(t, f.source)
	outPath := filepath.Join(t.TempDir(), "recovery.age")
	unwanted := filepath.Join(t.TempDir(), "must-not-create")
	t.Setenv("GONETIK_DATA_DIR", unwanted)
	badConfig := filepath.Join(t.TempDir(), "invalid.yml")
	exportRequire(t, os.WriteFile(badConfig, []byte("this: [not closed"), 0600))
	args := replaceExportFlag(exportArgs(f, outPath), "--kind", "plain,sensitive,binary")
	args = append([]string{"--config", badConfig}, args...)
	var stdout bytes.Buffer
	stderr, err := runExportCLI(context.Background(), args, &stdout)
	exportRequire(t, err)
	if stderr != "" || strings.Contains(stdout.String(), exportSecret) || strings.Contains(stdout.String(), f.identity.String()) {
		t.Fatal("CLI disclosed recovery secrets")
	}
	var summary struct {
		Output    string `json:"output"`
		Devices   int    `json:"devices"`
		Artifacts int    `json:"artifacts"`
		Bytes     int64  `json:"ciphertext_bytes"`
		SHA       string `json:"sha256"`
	}
	exportRequire(t, json.Unmarshal(stdout.Bytes(), &summary))
	cipher, err := os.ReadFile(outPath)
	exportRequire(t, err)
	h := sha256.Sum256(cipher)
	if summary.Output != outPath || summary.Devices != 1 || summary.Artifacts != 3 || summary.Bytes != int64(len(cipher)) || summary.SHA != hex.EncodeToString(h[:]) {
		t.Fatal("CLI summary mismatch")
	}
	var fields map[string]json.RawMessage
	exportRequire(t, json.Unmarshal(stdout.Bytes(), &fields))
	if len(fields) != 5 {
		t.Fatal("unexpected CLI summary fields")
	}
	members := readExportTar(t, outPath, f.identity)
	if len(members) != 5 {
		t.Fatal("missing archive members")
	}
	var passwords struct {
		Backups []struct {
			Password string `json:"password"`
		} `json:"backups"`
	}
	exportRequire(t, json.Unmarshal(members["passwords.json"], &passwords))
	if len(passwords.Backups) != 1 || passwords.Backups[0].Password != exportSecret {
		t.Fatal("recovery password unavailable")
	}
	if !reflect.DeepEqual(before, exportHashes(t, f.source)) {
		t.Fatal("CLI changed source files or modes")
	}
	if _, err := os.Stat(unwanted); !os.IsNotExist(err) {
		t.Fatal("CLI initialized application data")
	}
}

func TestBackupExportCLIInvalidArgumentsAreRedacted(t *testing.T) {
	f := seedExportCLI(t)
	before := exportHashes(t, f.source)
	for _, name := range []string{"missing-source", "missing-kind", "missing-recipient", "missing-output", "missing-selector", "both-selectors", "false-all", "duplicate-device", "duplicate-kind", "unknown-kind", "private-identity", "unknown-flag", "bad-integer", "zero-text-limit", "zero-cipher-limit", "stdout-payload", "positional"} {
		t.Run(name, func(t *testing.T) {
			parent := t.TempDir()
			out := filepath.Join(parent, "out.age")
			args := exportArgs(f, out)
			switch name {
			case "missing-source":
				args = removeExportFlag(args, "--source")
			case "missing-kind":
				args = removeExportFlag(args, "--kind")
			case "missing-recipient":
				args = removeExportFlag(args, "--recipient")
			case "missing-output":
				args = removeExportFlag(args, "--output")
			case "missing-selector":
				args = removeExportFlag(args, "--device-id")
			case "both-selectors":
				args = append(args, "--all")
			case "false-all":
				args = append(removeExportFlag(args, "--device-id"), "--all=false")
			case "duplicate-device":
				args = append(args, "--device-id", strconv.FormatInt(f.id, 10))
			case "duplicate-kind":
				args = append(args, "--kind", "plain")
			case "unknown-kind":
				args = replaceExportFlag(args, "--kind", exportSecret)
			case "private-identity":
				args = replaceExportFlag(args, "--recipient", f.identity.String())
			case "unknown-flag":
				args = append(args, "--"+exportSecret)
			case "bad-integer":
				args = append(args, "--max-text-bytes", f.identity.String())
			case "zero-text-limit":
				args = append(args, "--max-text-bytes", "0")
			case "zero-cipher-limit":
				args = append(args, "--max-ciphertext-bytes", "0")
			case "stdout-payload":
				args = replaceExportFlag(args, "--output", "-")
			case "positional":
				args = append(args, f.identity.String())
			}
			var stdout bytes.Buffer
			stderr, err := runExportCLI(context.Background(), args, &stdout)
			if err == nil {
				t.Fatal("invalid argument accepted")
			}
			if stdout.Len() != 0 || strings.Contains(stderr+err.Error(), exportSecret) || strings.Contains(stderr+err.Error(), f.identity.String()) {
				t.Fatal("invalid argument disclosed secret input")
			}
			entries, e := os.ReadDir(parent)
			exportRequire(t, e)
			if len(entries) != 0 {
				t.Fatal("invalid arguments created output")
			}
		})
	}
	if !reflect.DeepEqual(before, exportHashes(t, f.source)) {
		t.Fatal("invalid arguments changed source")
	}
}

func TestBackupExportCLIFilesAndLimits(t *testing.T) {
	f := seedExportCLI(t)
	before := exportHashes(t, f.source)
	for _, name := range []string{"missing-source", "inside-source", "existing-output", "missing-stream", "missing-device", "cipher-budget", "raw-budget"} {
		t.Run(name, func(t *testing.T) {
			parent := t.TempDir()
			out := filepath.Join(parent, "out.age")
			args := exportArgs(f, out)
			switch name {
			case "missing-source":
				args = replaceExportFlag(args, "--source", filepath.Join(parent, "missing"))
			case "inside-source":
				args = replaceExportFlag(args, "--output", filepath.Join(f.source, "must-not-write.age"))
			case "existing-output":
				exportRequire(t, os.WriteFile(out, []byte("existing"), 0600))
			case "missing-stream":
				args = append(removeExportFlag(replaceExportFlag(args, "--kind", "binary"), "--device-id"), "--all")
			case "missing-device":
				args = replaceExportFlag(args, "--device-id", "999")
			case "cipher-budget":
				args = append(args, "--max-ciphertext-bytes", "400")
			case "raw-budget":
				args = append(args, "--max-total-bytes", "1")
			}
			var stdout bytes.Buffer
			_, err := runExportCLI(context.Background(), args, &stdout)
			if err == nil || stdout.Len() != 0 {
				t.Fatal("file/limit failure reported success")
			}
			entries, e := os.ReadDir(parent)
			exportRequire(t, e)
			if name == "existing-output" {
				b, e := os.ReadFile(out)
				exportRequire(t, e)
				if len(entries) != 1 || string(b) != "existing" {
					t.Fatal("existing output changed")
				}
			} else if len(entries) != 0 {
				t.Fatal("failed command left files")
			}
		})
	}
	if !reflect.DeepEqual(before, exportHashes(t, f.source)) {
		t.Fatal("file failure changed source")
	}
}

type brokenExportSummary struct{}

func (brokenExportSummary) Write([]byte) (int, error) { return 0, errors.New(exportSecret) }

func TestBackupExportCLISummaryFailurePreservesPublication(t *testing.T) {
	f := seedExportCLI(t)
	out := filepath.Join(t.TempDir(), "published.age")
	_, err := runExportCLI(context.Background(), exportArgs(f, out), brokenExportSummary{})
	if err == nil || !strings.Contains(err.Error(), "archive published") || strings.Contains(err.Error(), exportSecret) {
		t.Fatal("summary failure lost publication state or leaked writer error")
	}
	members := readExportTar(t, out, f.identity)
	if len(members) != 2 {
		t.Fatal("summary failure lost valid archive")
	}
}

func TestBackupExportCLICanceledContext(t *testing.T) {
	f := seedExportCLI(t)
	before := exportHashes(t, f.source)
	parent := t.TempDir()
	out := filepath.Join(parent, "not-published.age")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var stdout bytes.Buffer
	_, err := runExportCLI(ctx, exportArgs(f, out), &stdout)
	if !errors.Is(err, context.Canceled) || stdout.Len() != 0 {
		t.Fatal("command context cancellation failed")
	}
	entries, err := os.ReadDir(parent)
	exportRequire(t, err)
	if len(entries) != 0 {
		t.Fatal("canceled command created output")
	}
	if !reflect.DeepEqual(before, exportHashes(t, f.source)) {
		t.Fatal("canceled command changed source")
	}
}

func TestBackupExportCLIAllDevicesPlain(t *testing.T) {
	f := seedExportCLI(t)
	out := filepath.Join(t.TempDir(), "all.age")
	args := append(removeExportFlag(exportArgs(f, out), "--device-id"), "--all")
	var stdout bytes.Buffer
	_, err := runExportCLI(context.Background(), args, &stdout)
	exportRequire(t, err)
	var summary struct {
		Devices   int `json:"devices"`
		Artifacts int `json:"artifacts"`
	}
	exportRequire(t, json.Unmarshal(stdout.Bytes(), &summary))
	members := readExportTar(t, out, f.identity)
	if summary.Devices != 2 || summary.Artifacts != 2 || len(members) != 3 {
		t.Fatal("all-device CLI selection mismatch")
	}
	if _, ok := members["passwords.json"]; ok {
		t.Fatal("plain-only CLI export included passwords")
	}
}
