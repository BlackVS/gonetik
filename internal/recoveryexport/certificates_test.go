package recoveryexport

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/BlackVS/gonetik/internal/blob"
	"github.com/BlackVS/gonetik/internal/certcapture"
	"github.com/BlackVS/gonetik/internal/certcontainer"
	"github.com/BlackVS/gonetik/internal/secret"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
	"golang.org/x/crypto/ssh"
)

const publicOperation = "11111111111111111111111111111111"
const privateOperation = "22222222222222222222222222222222"
const captureAttempt = "33333333333333333333333333333333"
const capturePassword = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func jsonBytes(t *testing.T, v any) []byte {
	t.Helper()
	b, e := json.Marshal(v)
	require(t, e)
	return b
}

// Build real shipped-schema rows and age blobs, then close and copy everything.
// The SQL models completed publication with unresolved remote cleanup and an
// incomplete attempt. No source store is opened by the reader under test.
func seedCertificates(t *testing.T) fixture {
	t.Helper()
	f := seed(t)
	key, e := os.ReadFile(filepath.Join(f.dir, "master.key"))
	require(t, e)
	box, e := secret.New(key)
	require(t, e)
	bs, e := blob.New(filepath.Join(f.dir, "blobs"), box)
	require(t, e)
	db, e := sql.Open("sqlite", strings.Replace(coldURI(filepath.Join(f.dir, "gonetik.db")), "mode=ro&immutable=1", "mode=rw", 1))
	require(t, e)
	defer db.Close()
	var instance string
	require(t, db.QueryRow(`SELECT instance_id FROM devices WHERE id=1`).Scan(&instance))
	pub, _, e := ed25519.GenerateKey(rand.Reader)
	require(t, e)
	pk, e := ssh.NewPublicKey(pub)
	require(t, e)
	source := certcapture.Source{OSVersion: "7.fixture", CertificateID: "*A", Name: "synthetic", PinnedHostKey: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pk))), Authority: certcapture.AuthorityNo}
	reqs := sqlite.CertificateRequirements{ChainKnown: true, ChainSHA256: []string{strings.Repeat("a", 64)}, ServicesKnown: false}
	der, e := os.ReadFile("../certcontainer/testdata/rsa.der")
	require(t, e)
	identity := sha256.Sum256(der)
	items := []sqlite.CertificateAttemptSelection{
		{Selection: certcapture.Selection{SHA256: identity, Mode: certcontainer.PublicOnly}, Requirements: reqs},
		{Selection: certcapture.Selection{SHA256: identity, Mode: certcontainer.PrivateKeyRequired, AllowPrivateCA: true}, Requirements: reqs},
	}
	// Attempts prohibit selecting the same identity twice, so only the private
	// capture is linked; the public capture proves eligible unlinked history.
	manifest := []sqlite.CertificateAttemptSelection{items[1], {Selection: certcapture.Selection{SHA256: sha256.Sum256([]byte("missing selection")), Mode: certcontainer.PublicOnly}}}
	_, e = db.Exec(`INSERT INTO certificate_attempts(id,device_id,device_id_at_capture,device_instance_id,pinned_host_key,manifest_json,created_at) VALUES (?,1,1,?,?,?,'2026-10-01T00:00:00Z')`, captureAttempt, instance, source.PinnedHostKey, string(jsonBytes(t, manifest)))
	require(t, e)
	for i, id := range []string{publicOperation, privateOperation} {
		var data, sealed []byte
		pass := ""
		if i == 0 {
			data, e = os.ReadFile("../certcontainer/testdata/rsa-public-modern.p12")
		} else {
			var raw []byte
			raw, e = os.ReadFile("testdata/rsa-capture.p12.base64")
			require(t, e)
			data, e = base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw)))
			require(t, e)
			pass = capturePassword
			sealed, e = box.Seal([]byte(pass), secret.CertificateCapturePasswordAAD(1, instance, id))
		}
		require(t, e)
		report, e := certcontainer.Verify(data, pass, identity, items[i].Selection.Mode)
		require(t, e)
		_, e = bs.Put(id, bytes.NewReader(data))
		require(t, e)
		_, e = db.Exec(`INSERT INTO certificate_captures(operation_id,device_id,device_id_at_capture,device_instance_id,blob_id,selected_sha256,mode,allow_private_ca,source_json,requirements_json,password_sealed,created_at,updated_at) VALUES (?,1,1,?,?,?,?,?,?,?,?,'2026-10-01T00:00:00+01:00','2026-10-01T00:00:00Z')`, id, instance, id, identity[:], int(items[i].Selection.Mode), items[i].Selection.AllowPrivateCA, string(jsonBytes(t, source)), string(jsonBytes(t, reqs)), sealed)
		require(t, e)
		if i == 1 {
			_, e = db.Exec(`INSERT INTO certificate_attempt_items(attempt_id,position,operation_id) VALUES (?,0,?)`, captureAttempt, id)
			require(t, e)
		}
		_, e = db.Exec(`INSERT INTO certificate_capture_files(operation_id,role,name,router_id,size_bytes,sha256,observed_at,updated_at) VALUES (?,'artifact',?,'*1',?,?,'2026-10-01T00:00:00Z','2026-10-01T00:00:00Z')`, id, "gonetik-cert-"+id+"-artifact.p12", len(data), report.SHA256[:])
		require(t, e)
		_, e = db.Exec(`UPDATE certificate_captures SET state='verified',verified_at='2026-10-01T00:00:00Z',report_json=? WHERE operation_id=?`, string(jsonBytes(t, report)), id)
		require(t, e)
		_, e = db.Exec(`INSERT INTO certificate_publication_claims(operation_id,claimed_at) VALUES (?,'2026-10-01T00:00:00Z')`, id)
		require(t, e)
		_, e = db.Exec(`INSERT INTO certificate_backups(operation_id,published_at) VALUES (?,'2026-10-01T00:00:01Z')`, id)
		require(t, e)
	}
	_, e = db.Exec(`UPDATE certificate_attempts SET state='incomplete',finished_at='2026-10-01T00:00:02Z'`)
	require(t, e)
	require(t, db.Close())
	return clone(t, f)
}

func TestCertificatesColdCopy(t *testing.T) {
	f := seedCertificates(t)
	before := hashes(t, f.dir)
	r := open(t, f, DefaultLimits())
	var certs []CertificateContent
	var ordinary []Content
	devices, e := r.ReadCertificates(context.Background(), CertificateSelection{Ordinary: &Selection{DeviceIDs: []int64{1}, Kinds: []Kind{Binary, Plain}}, OperationIDs: []string{privateOperation, publicOperation}}, certcontainer.MaxBytes, func(c Content) error { ordinary = append(ordinary, c); return nil }, func(c CertificateContent) error { certs = append(certs, c); return nil })
	require(t, e)
	if len(devices) != 1 || len(ordinary) != 2 || len(certs) != 2 || ordinary[0].Password != hidden || certs[0].Password() != "" || certs[1].Password() != capturePassword {
		t.Fatal("selection or separate password namespace mismatch")
	}
	for i, c := range certs {
		a := c.Metadata()
		if a.Path != fmt.Sprintf("certificates/%d.p12", i+1) || a.Binding.DeviceID != 1 || a.Detached || !a.Requirements.ChainKnown || a.Requirements.ServicesKnown || len(a.Requirements.ChainSHA256) != 1 || a.CreatedAt.Hour() != 23 {
			t.Fatal("metadata projection mismatch")
		}
		r, e := certcontainer.Verify(c.Data(), c.Password(), a.Selection.SHA256, a.Selection.Mode)
		require(t, e)
		if !sameReport(r, a.Report) {
			t.Fatal("readback mismatch")
		}
		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%d"} {
			if strings.Contains(fmt.Sprintf(verb, c), capturePassword) {
				t.Fatal("format exposed password")
			}
		}
		if _, e = json.Marshal(c); e == nil {
			t.Fatal("content serialized")
		}
	}
	if certs[0].Metadata().Attempt != nil || certs[1].Metadata().Attempt == nil || certs[1].Metadata().Attempt.State != "incomplete" || certs[1].Metadata().Attempt.SelectionCount != 2 {
		t.Fatal("partial attempt provenance mismatch")
	}
	require(t, r.Close())
	if !reflect.DeepEqual(before, hashes(t, f.dir)) {
		t.Fatal("cold source changed")
	}
	// Deletion detaches capture and attempt; a reused numeric ID must never
	// replace original provenance or prevent certificate-only recovery.
	g := clone(t, f)
	mutate(t, g.dir, `PRAGMA foreign_keys=ON; DELETE FROM devices WHERE id=1; INSERT INTO devices(id,name,address,instance_id,created_at,updated_at) VALUES (1,'replacement','192.0.2.99','aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa','2026-10-01T00:00:00Z','2026-10-01T00:00:00Z')`)
	r2 := open(t, g, DefaultLimits())
	devices, e = r2.ReadCertificates(context.Background(), CertificateSelection{OperationIDs: []string{privateOperation}}, certcontainer.MaxBytes, nil, func(c CertificateContent) error {
		if !c.Metadata().Detached || c.Metadata().Binding.InstanceID == strings.Repeat("a", 32) || c.Password() != capturePassword {
			t.Fatal("detached capture rebound")
		}
		return nil
	})
	require(t, e)
	if len(devices) != 0 {
		t.Fatal("certificate-only read selected inventory")
	}
}

func TestCertificatesRefuseMalformedColdCopy(t *testing.T) {
	base := seedCertificates(t)
	cases := []struct {
		name, sql string
		file      func(*testing.T, fixture)
	}{
		{name: "missing published record", sql: `DELETE FROM certificate_backups WHERE operation_id='` + privateOperation + `'`},
		{name: "wrong schema", sql: `DELETE FROM schema_migrations WHERE version=(SELECT max(version) FROM schema_migrations)`},
		{name: "wrong instance", sql: `UPDATE devices SET instance_id='aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' WHERE id=1`},
		{name: "oversized metadata", sql: `DROP TRIGGER certificate_capture_immutable; UPDATE certificate_captures SET source_json=json_object('Name',replace(hex(zeroblob(600000)),'0','x')) WHERE operation_id='` + privateOperation + `'`},
		{name: "duplicate JSON", sql: `DROP TRIGGER certificate_capture_immutable; UPDATE certificate_captures SET source_json=substr(source_json,1,length(source_json)-1)||',"Name":"duplicate"}' WHERE operation_id='` + privateOperation + `'`},
		{name: "unknown requirements", sql: `DROP TRIGGER certificate_capture_immutable; UPDATE certificate_captures SET requirements_json='{}' WHERE operation_id='` + privateOperation + `'`},
		{name: "unknown service with values", sql: `DROP TRIGGER certificate_capture_immutable; UPDATE certificate_captures SET requirements_json=json_set(requirements_json,'$.Services',json('["service"]')) WHERE operation_id='` + privateOperation + `'`},
		{name: "source control character", sql: `DROP TRIGGER certificate_capture_immutable; UPDATE certificate_captures SET source_json=json_set(source_json,'$.Name',char(10)) WHERE operation_id='` + privateOperation + `'`},
		{name: "wrong reported identity", sql: `DROP TRIGGER certificate_capture_immutable; UPDATE certificate_captures SET report_json=json_set(report_json,'$.Selected.SPKISHA256[0]',255) WHERE operation_id='` + privateOperation + `'`},
		{name: "bad report", sql: `DROP TRIGGER certificate_capture_immutable; UPDATE certificate_captures SET report_json=json_set(report_json,'$.HasMAC',json('false')) WHERE operation_id='` + privateOperation + `'`},
		{name: "bad timestamp", sql: `UPDATE certificate_backups SET published_at='not a time' WHERE operation_id='` + privateOperation + `'`},
		{name: "cross attempt", sql: `DROP TRIGGER certificate_attempt_immutable; UPDATE certificate_attempts SET device_instance_id='aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'`},
		{name: "wrong receipt", sql: `DROP TRIGGER certificate_file_identity; UPDATE certificate_capture_files SET sha256=zeroblob(32) WHERE operation_id='` + privateOperation + `'`},
		{name: "binary password AAD", sql: `UPDATE certificate_captures SET password_sealed=(SELECT password_sealed FROM binary_backups WHERE device_id=1) WHERE operation_id='` + privateOperation + `'`},
		{name: "oversized sealed password", sql: `UPDATE certificate_captures SET password_sealed=zeroblob(4097) WHERE operation_id='` + privateOperation + `'`},
		{name: "missing blob", file: func(t *testing.T, f fixture) {
			require(t, os.Remove(filepath.Join(f.dir, "blobs", "22", privateOperation+".age")))
		}},
		{name: "corrupt blob", file: func(t *testing.T, f fixture) {
			require(t, os.WriteFile(filepath.Join(f.dir, "blobs", "22", privateOperation+".age"), []byte("invalid"), 0600))
		}},
		{name: "oversized ciphertext", file: func(t *testing.T, f fixture) {
			require(t, os.Truncate(filepath.Join(f.dir, "blobs", "22", privateOperation+".age"), certcontainer.MaxBytes+65537))
		}},
		{name: "wrong master key", file: func(t *testing.T, f fixture) {
			require(t, os.WriteFile(filepath.Join(f.dir, "master.key"), bytes.Repeat([]byte{7}, 32), 0600))
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := clone(t, base)
			if tc.sql != "" {
				mutate(t, f.dir, tc.sql)
			}
			if tc.file != nil {
				tc.file(t, f)
			}
			before := hashes(t, f.dir)
			r := open(t, f, DefaultLimits())
			calls := 0
			_, e := r.ReadCertificates(context.Background(), CertificateSelection{OperationIDs: []string{privateOperation}}, certcontainer.MaxBytes, nil, func(CertificateContent) error { calls++; return nil })
			if e == nil || calls != 0 || strings.Contains(e.Error(), capturePassword) {
				t.Fatal("malformed selected artifact accepted or leaked")
			}
			require(t, r.Close())
			if !reflect.DeepEqual(before, hashes(t, f.dir)) {
				t.Fatal("failure changed source")
			}
		})
	}
}

func TestCertificateAttemptStatesRemainEligible(t *testing.T) {
	base := seedCertificates(t)
	for _, state := range []string{"running", "captured"} {
		t.Run(state, func(t *testing.T) {
			f := clone(t, base)
			if state == "running" {
				mutate(t, f.dir, `DROP TRIGGER certificate_attempt_immutable; UPDATE certificate_attempts SET state='running',finished_at=NULL`)
			} else {
				mutate(t, f.dir, `DROP TRIGGER certificate_attempt_immutable; UPDATE certificate_attempts SET manifest_json=json_remove(manifest_json,'$[1]'),state='captured'`)
			}
			r := open(t, f, DefaultLimits())
			_, e := r.ReadCertificates(context.Background(), CertificateSelection{OperationIDs: []string{privateOperation}}, certcontainer.MaxBytes, nil, func(c CertificateContent) error {
				if c.Metadata().Attempt.State != state {
					t.Fatal("attempt state changed")
				}
				return nil
			})
			require(t, e)
		})
	}
}

func TestCertificateSelectionBudgetsAndCancellation(t *testing.T) {
	f := seedCertificates(t)
	r := open(t, f, DefaultLimits())
	for _, ids := range [][]string{nil, {publicOperation, publicOperation}, {strings.ToUpper(privateOperation[:1]) + "Z"}, {strings.Repeat("1", 33)}, make([]string, 65)} {
		_, e := r.ReadCertificates(context.Background(), CertificateSelection{OperationIDs: ids}, certcontainer.MaxBytes, nil, func(CertificateContent) error { t.Fatal("invalid selection visited"); return nil })
		if e == nil {
			t.Fatal("invalid selection accepted")
		}
	}
	selection := CertificateSelection{OperationIDs: []string{publicOperation, privateOperation}, Ordinary: &Selection{DeviceIDs: []int64{1}, Kinds: []Kind{Plain}}}
	// Malformed later metadata must fail before the ordinary callback.
	bad := selection
	bad.OperationIDs = []string{publicOperation, strings.Repeat("f", 32)}
	_, e := r.ReadCertificates(context.Background(), bad, certcontainer.MaxBytes, func(Content) error { t.Fatal("metadata preflight was late"); return nil }, func(CertificateContent) error { t.Fatal("metadata preflight was late"); return nil })
	if e == nil {
		t.Fatal("missing selection accepted")
	}
	for _, limit := range []int64{0, -1, certcontainer.MaxBytes + 1, 1} {
		_, e = r.ReadCertificates(context.Background(), selection, limit, func(Content) error { return nil }, func(CertificateContent) error { t.Fatal("limit ignored"); return nil })
		if e == nil {
			t.Fatal("invalid/exceeded limit accepted")
		}
	}
	var total int64 = int64(len(plainData))
	_, e = r.ReadCertificates(context.Background(), selection, certcontainer.MaxBytes, func(Content) error { return nil }, func(c CertificateContent) error { total += int64(len(c.Data())); return nil })
	require(t, e)
	limits := DefaultLimits()
	limits.TotalBytes = total - 1
	r2 := open(t, f, limits)
	visits := 0
	_, e = r2.ReadCertificates(context.Background(), selection, certcontainer.MaxBytes, func(Content) error { visits++; return nil }, func(CertificateContent) error { visits++; return nil })
	if e == nil || visits != 2 {
		t.Fatal("shared aggregate byte budget ignored")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, e = r.ReadCertificates(ctx, selection, certcontainer.MaxBytes, nil, nil)
	if !errors.Is(e, context.Canceled) {
		t.Fatal("initial cancellation lost")
	}
	ctx, cancel = context.WithCancel(context.Background())
	defer cancel()
	_, e = r.ReadCertificates(ctx, selection, certcontainer.MaxBytes, func(Content) error { cancel(); return nil }, func(CertificateContent) error { t.Fatal("visited after cancellation"); return nil })
	if !errors.Is(e, context.Canceled) {
		t.Fatal("callback cancellation lost")
	}
	want := errors.New("visitor secret")
	_, e = r.ReadCertificates(context.Background(), CertificateSelection{OperationIDs: []string{publicOperation}}, certcontainer.MaxBytes, nil, func(CertificateContent) error { return want })
	if !errors.Is(e, want) || strings.Contains(e.Error(), want.Error()) {
		t.Fatal("visitor error contract changed")
	}
}

func TestStrictCertificateJSON(t *testing.T) {
	for _, raw := range []string{`{}`, `null`, `{"ChainKnown":null,"ChainSHA256":null,"ServicesKnown":false,"Services":null}`, `{"ChainKnown":true,"ChainKnown":false,"ChainSHA256":null,"ServicesKnown":false,"Services":null}`, `{"chainKnown":true,"ChainSHA256":null,"ServicesKnown":false,"Services":null}`, strings.Repeat("[", 34) + strings.Repeat("]", 34)} {
		var out sqlite.CertificateRequirements
		if decodeCertificateJSON([]byte(raw), &out) {
			t.Fatal("malformed JSON accepted")
		}
	}
}
