package sqlite

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/BlackVS/gonetik/internal/certcontainer"
	"github.com/BlackVS/gonetik/internal/domain"
)

func TestRecoveryCatalogValidationWriterMaximumCertificates(t *testing.T) {
	s := openTest(t)
	r, id, c, p := recoveryPayloadFixture(t, s)
	c.Format = 2
	base := c.Artifacts[0]
	c.Artifacts = nil
	passwords := map[string][]byte{}
	// Exercise the real metadata writer with its maximum artifact count. File
	// ledger rows stand in for already staged payloads; this test is about catalog
	// encoding and sealed metadata, not certificate parsing or filesystem custody.
	tx, err := s.db.BeginTx(t.Context(), nil)
	recoveryOK(t, err)
	defer tx.Rollback()
	digest := sha256.Sum256([]byte("synthetic recovery payload"))
	for i := 0; i < 4096; i++ {
		a := base
		a.ID = fmt.Sprintf("%032x", i+1)
		a.BlobID = fmt.Sprintf("%032x", i+8192)
		if i == 0 {
			a.BlobID = base.BlobID
		} else {
			_, err = tx.Exec(`INSERT INTO recovery_files(blob_id,operation_id,state,bytes,sha256) VALUES(?,?,'staged',?,?)`, a.BlobID, id, a.Bytes, hex.EncodeToString(digest[:]))
			recoveryOK(t, err)
		}
		a.Member = "certificates/" + a.ID + ".p12"
		a.Kind = "certificate"
		a.OriginalID = 0
		a.Certificate = &RecoveryCertificate{OperationID: a.ID, InstanceID: c.Devices[0].InstanceID, DeviceID: c.Devices[0].OriginalID, Report: certcontainer.Report{SizeBytes: int(a.Bytes), SHA256: digest}}
		c.Artifacts = append(c.Artifacts, a)
		passwords[a.ID] = []byte("synthetic-password")
	}
	recoveryOK(t, tx.Commit())
	_, err = r.Prepare(t.Context(), id, 1, p, c, passwords)
	recoveryOK(t, err)
	got, err := checkCatalogFixture(t, t.Context(), s, r, RecoveryCatalogLimits{100000, 64 << 20})
	recoveryOK(t, err)
	if got.Artifacts != 4096 || got.Secrets != 4096 {
		t.Fatalf("maximum writer catalog: %+v", got)
	}
}

func checkCatalogFixture(t *testing.T, ctx context.Context, s *Store, r *RecoveryStorage, limits RecoveryCatalogLimits) (RecoveryCatalogReport, error) {
	t.Helper()
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return RecoveryCatalogReport{}, err
	}
	defer tx.Rollback()
	return VerifyRecoveryCatalogs(ctx, tx, r.box, limits)
}

func TestRecoveryCatalogValidationLifecycle(t *testing.T) {
	s := openTest(t)
	r, id, c, p := recoveryPayloadFixture(t, s)
	preview := prepareRecoveryPayload(t, r, id, c, p)
	limits := RecoveryCatalogLimits{100, 32 << 20}
	want := RecoveryCatalogReport{Catalogs: 1, Devices: 1, Artifacts: 1, Secrets: 1, Sources: 1}
	check := func() {
		t.Helper()
		got, err := checkCatalogFixture(t, t.Context(), s, r, limits)
		recoveryOK(t, err)
		if got != want {
			t.Fatalf("report = %+v", got)
		}
	}
	check()
	check()
	recoveryOK(t, r.Commit(t.Context(), id, 2, preview))
	check()
	guard, release := recoveryGuard(t, s)
	recoveryOK(t, s.SetRecoveryProtection(guard, id, 3, false))
	recoveryOK(t, s.StartRecoveryCleanup(guard, id, 4, "deleted"))
	release()
	check()
	recoveryOK(t, r.Cleanup(t.Context(), id, 5))
	want = RecoveryCatalogReport{Sources: 1}
	check()
}

func TestRecoveryCatalogValidationRejectsCorruption(t *testing.T) {
	cases := map[string]string{
		"catalog":                `UPDATE recovery_catalog SET metadata='{}'`,
		"preview":                `UPDATE recovery_operations SET preview_digest=printf('%064d',0)`,
		"intent":                 `UPDATE recovery_operations SET intent_digest=printf('%064d',0)`,
		"device metadata":        `UPDATE recovery_devices SET metadata='{}'`,
		"artifact metadata":      `UPDATE recovery_artifacts SET metadata='{}'`,
		"missing secret":         `DELETE FROM recovery_secrets`,
		"wrong password binding": `UPDATE recovery_secrets SET sealed=zeroblob(80)`,
		"missing source":         `DELETE FROM recovery_sources`,
		"source digest":          `UPDATE recovery_sources SET source_digest=printf('%064d',0)`,
		"unowned metadata":       `DELETE FROM recovery_catalog`,
	}
	for name, query := range cases {
		t.Run(name, func(t *testing.T) {
			s := openTest(t)
			r, id, c, p := recoveryPayloadFixture(t, s)
			prepareRecoveryPayload(t, r, id, c, p)
			_, err := s.db.Exec(query)
			recoveryOK(t, err)
			got, err := checkCatalogFixture(t, t.Context(), s, r, RecoveryCatalogLimits{100, 32 << 20})
			if !errors.Is(err, ErrRecoveryIntegrity) || got != (RecoveryCatalogReport{}) {
				t.Fatalf("corruption accepted: %+v %v", got, err)
			}
		})
	}
}

func TestRecoveryCatalogValidationLimitsAndCancellation(t *testing.T) {
	s := openTest(t)
	r, id, c, p := recoveryPayloadFixture(t, s)
	prepareRecoveryPayload(t, r, id, c, p)
	for _, limits := range []RecoveryCatalogLimits{{1, 32 << 20}, {100, 1}, {0, 32 << 20}} {
		got, err := checkCatalogFixture(t, t.Context(), s, r, limits)
		if err == nil || got != (RecoveryCatalogReport{}) {
			t.Fatal("limit ignored")
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err := checkCatalogFixture(t, ctx, s, r, RecoveryCatalogLimits{100, 32 << 20})
	if !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

func TestRecoveryCatalogValidationOlderFieldSet(t *testing.T) {
	s := openTest(t)
	r, id, c, p := recoveryPayloadFixture(t, s)
	prepareRecoveryPayload(t, r, id, c, p)
	var raw, namespace string
	recoveryOK(t, s.db.QueryRow(`SELECT metadata FROM recovery_catalog`).Scan(&raw))
	recoveryOK(t, s.db.QueryRow(`SELECT id FROM recovery_namespace`).Scan(&namespace))
	raw = strings.Replace(raw, `,"Preparation":null`, "", 1)
	preview := recoveryDigest([]any{"recovery-preview-v1", namespace, id, p.ArchiveDigest, p.ArchiveBytes, json.RawMessage(raw)})
	_, err := s.db.Exec(`UPDATE recovery_catalog SET metadata=?`, raw)
	recoveryOK(t, err)
	_, err = s.db.Exec(`UPDATE recovery_operations SET preview_digest=?`, preview)
	recoveryOK(t, err)
	got, err := checkCatalogFixture(t, t.Context(), s, r, RecoveryCatalogLimits{100, 32 << 20})
	recoveryOK(t, err)
	if got.Catalogs != 1 {
		t.Fatal(got)
	}
}

func TestRecoveryMetadataStructuralBounds(t *testing.T) {
	for _, raw := range []string{`{"Format":1,"Format":2}`, `{"Unknown":1}`, strings.Repeat("[", 34) + "0" + strings.Repeat("]", 34), `{"Devices":[` + strings.Repeat("{},", 4096) + `{}]}`, `{} {}`} {
		var c RecoveryCatalog
		if decodeRecoveryMetadata([]byte(raw), &c) == nil {
			t.Fatal("malformed or excessive JSON accepted")
		}
	}
	want := RecoverySource{Kind: "local"}
	raw, _ := json.Marshal(want)
	var got RecoverySource
	recoveryOK(t, decodeRecoveryMetadata(raw, &got))
	if !reflect.DeepEqual(got, want) {
		t.Fatal(got)
	}
}

func TestRecoveryCatalogValidationPreservesLaterAssociations(t *testing.T) {
	s := openTest(t)
	r, id, c, p := recoveryPayloadFixture(t, s)
	preview := prepareRecoveryPayload(t, r, id, c, p)
	recoveryOK(t, r.Commit(t.Context(), id, 2, preview))
	target, err := s.CreateDevice(t.Context(), domain.Device{Name: "replacement", Address: "192.0.2.9"})
	recoveryOK(t, err)
	var instance string
	recoveryOK(t, s.db.QueryRow(`SELECT instance_id FROM devices WHERE id=?`, target).Scan(&instance))
	recoveryOK(t, r.AddSource(t.Context(), id, 3, RecoverySource{Kind: "s3-asserted", Endpoint: "https://storage.example", Region: "local", Bucket: "backups", Key: "copy", Version: "version-1"}))
	recoveryOK(t, r.Associate(t.Context(), id, 3, c.Devices[0].ID, RecoveryAssociation{DeviceID: target, InstanceID: instance, MismatchAcknowledged: true}))
	got, err := checkCatalogFixture(t, t.Context(), s, r, RecoveryCatalogLimits{100, 32 << 20})
	recoveryOK(t, err)
	if got.Sources != 2 {
		t.Fatal(got)
	}
	_, err = s.db.Exec(`DELETE FROM devices WHERE id=?`, target)
	recoveryOK(t, err)
	_, err = checkCatalogFixture(t, t.Context(), s, r, RecoveryCatalogLimits{100, 32 << 20})
	recoveryOK(t, err)
}
