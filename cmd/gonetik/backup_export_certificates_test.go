package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/BlackVS/gonetik/internal/blob"
	"github.com/BlackVS/gonetik/internal/certcapture"
	"github.com/BlackVS/gonetik/internal/certcontainer"
	"github.com/BlackVS/gonetik/internal/secret"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
	"golang.org/x/crypto/ssh"
)

const exportCertificateID = "abcdef0123456789abcdef0123456789"

func seedExportCertificate(t *testing.T, f exportFixture) {
	t.Helper()
	db, e := sql.Open("sqlite", filepath.Join(f.source, "gonetik.db"))
	exportRequire(t, e)
	defer db.Close()
	var instance string
	exportRequire(t, db.QueryRow("SELECT instance_id FROM devices WHERE id=?", f.id).Scan(&instance))
	box, e := secret.LoadOrCreate(filepath.Join(f.source, "master.key"))
	exportRequire(t, e)
	bs, e := blob.New(filepath.Join(f.source, "blobs"), box)
	exportRequire(t, e)
	data, e := os.ReadFile("../../internal/certcontainer/testdata/rsa-public-modern.p12")
	exportRequire(t, e)
	der, e := os.ReadFile("../../internal/certcontainer/testdata/rsa.der")
	exportRequire(t, e)
	hash := sha256.Sum256(der)
	report, e := certcontainer.Verify(data, "", hash, certcontainer.PublicOnly)
	exportRequire(t, e)
	_, e = bs.Put(exportCertificateID, bytes.NewReader(data))
	exportRequire(t, e)
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{4}, 32))
	pub, e := ssh.NewPublicKey(key.Public())
	exportRequire(t, e)
	source, e := json.Marshal(certcapture.Source{OSVersion: "7.fixture", CertificateID: "*A", PinnedHostKey: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))})
	exportRequire(t, e)
	requirements, e := json.Marshal(sqlite.CertificateRequirements{})
	exportRequire(t, e)
	raw, e := json.Marshal(report)
	exportRequire(t, e)
	_, e = db.Exec(`INSERT INTO certificate_captures(operation_id,device_id,device_id_at_capture,device_instance_id,blob_id,selected_sha256,mode,allow_private_ca,source_json,requirements_json,state,report_json,verified_at,created_at,updated_at) VALUES(?,?,?,?,?,?,1,0,?,?,'verified',?,'2026-10-01T00:00:00Z','2026-10-01T00:00:00Z','2026-10-01T00:00:00Z')`, exportCertificateID, f.id, f.id, instance, exportCertificateID, hash[:], string(source), string(requirements), string(raw))
	exportRequire(t, e)
	_, e = db.Exec(`INSERT INTO certificate_capture_files(operation_id,role,name,router_id,size_bytes,sha256,observed_at,updated_at) VALUES(?,'artifact',?,'*1',?,?,'2026-10-01T00:00:00Z','2026-10-01T00:00:00Z')`, exportCertificateID, "gonetik-cert-"+exportCertificateID+"-artifact.p12", len(data), report.SHA256[:])
	exportRequire(t, e)
	_, e = db.Exec(`INSERT INTO certificate_publication_claims(operation_id,claimed_at) VALUES(?,'2026-10-01T00:00:00Z')`, exportCertificateID)
	exportRequire(t, e)
	_, e = db.Exec(`INSERT INTO certificate_backups(operation_id,published_at) VALUES(?,'2026-10-01T00:00:00Z')`, exportCertificateID)
	exportRequire(t, e)
	exportRequire(t, db.Close())
}

func TestBackupExportCertificateCLI(t *testing.T) {
	f := seedExportCLI(t)
	seedExportCertificate(t, f)
	before := exportHashes(t, f.source)
	for _, mixed := range []bool{false, true} {
		t.Run(strconv.FormatBool(mixed), func(t *testing.T) {
			out := filepath.Join(t.TempDir(), "certificates.age")
			args := []string{"backup", "export", "--source", f.source, "--archive-version", "2", "--certificate-id", exportCertificateID, "--recipient", f.identity.Recipient().String(), "--output", out}
			if mixed {
				args = append(args, "--device-id", strconv.FormatInt(f.id, 10), "--kind", "plain,binary")
			}
			var stdout bytes.Buffer
			stderr, e := runExportCLI(context.Background(), args, &stdout)
			exportRequire(t, e)
			if stderr != "" || strings.Contains(stdout.String(), exportSecret) || strings.Contains(stdout.String(), exportCertificateID) {
				t.Fatal("summary leaked artifact details")
			}
			var summary struct{ Devices, Artifacts int }
			exportRequire(t, json.Unmarshal(stdout.Bytes(), &summary))
			want := 1
			if mixed {
				want = 3
			}
			if summary.Devices != 1 || summary.Artifacts != want {
				t.Fatal("summary counts mismatch")
			}
			members := readExportTar(t, out, f.identity)
			var manifest struct {
				Version      int
				Certificates []struct {
					OperationID string `json:"operation_id"`
					Path        string
				}
			}
			exportRequire(t, json.Unmarshal(members["manifest.json"], &manifest))
			if manifest.Version != 2 || len(manifest.Certificates) != 1 || manifest.Certificates[0].OperationID != exportCertificateID || len(members["certificates/1.p12"]) == 0 {
				t.Fatal("certificate CLI selection lost")
			}
			_, secrets := members["secrets.json"]
			if secrets != mixed {
				t.Fatal("incorrect secret member presence")
			}
		})
	}
	if !reflect.DeepEqual(before, exportHashes(t, f.source)) {
		t.Fatal("CLI changed source")
	}
}

func TestBackupExportCertificateCLIRefusals(t *testing.T) {
	f := seedExportCLI(t)
	for _, flags := range [][]string{
		{"--archive-version", "1", "--certificate-id", exportCertificateID},
		{"--archive-version", "9"},
		{"--archive-version", "2"},
		{"--archive-version", "2", "--certificate-id", ""},
		{"--archive-version", "2", "--certificate-id", exportSecret},
		{"--archive-version", "2", "--certificate-id", strings.ToUpper(exportCertificateID)},
		{"--archive-version", "2", "--certificate-id", exportCertificateID + "," + exportCertificateID},
		{"--archive-version", "2", "--certificate-id", exportCertificateID, "--kind", "plain"},
		{"--archive-version", "2", "--certificate-id", exportCertificateID, "--all"},
		{"--archive-version", "2", "--certificate-id", exportCertificateID, "--all=false"},
		{"--archive-version", "2", "--certificate-id", exportCertificateID, "--max-certificate-bytes", "4194305"},
		{"--archive-version", "2", "--certificate-id", exportCertificateID, "--max-certificate-bytes", "0"},
	} {
		parent := t.TempDir()
		out := filepath.Join(parent, "no-output.age")
		args := []string{"backup", "export", "--source", f.source, "--recipient", f.identity.Recipient().String(), "--output", out}
		args = append(args, flags...)
		var stdout bytes.Buffer
		stderr, e := runExportCLI(context.Background(), args, &stdout)
		if e == nil || stdout.Len() != 0 || strings.Contains(e.Error()+stderr, exportSecret) {
			t.Fatal("invalid request succeeded or disclosed input")
		}
		files, e := os.ReadDir(parent)
		exportRequire(t, e)
		if len(files) != 0 {
			t.Fatal("invalid request left output")
		}
	}
}
