package recoveryexport

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/BlackVS/gonetik/internal/certcontainer"
	"github.com/BlackVS/gonetik/internal/secret"
	"github.com/BlackVS/gonetik/internal/snapshot"
)

func TestHistoryAllVersionsAndUnchangedSource(t *testing.T) {
	f := seedCertificates(t)
	before := hashes(t, f.dir)
	r := open(t, f, DefaultLimits())
	report, err := r.VerifyHistory(context.Background(), 9, certcontainer.MaxBytes)
	require(t, err)
	if report.PlainSnapshots != 4 || report.SensitiveSnapshots != 1 || report.BinaryBackups != 2 || report.CertificateBackups != 2 || report.DecodedBytes <= 0 {
		t.Fatal("incomplete history counts", report)
	}
	second, err := r.VerifyHistory(context.Background(), 9, certcontainer.MaxBytes)
	require(t, err)
	if report != second {
		t.Fatal("read-only replay differs")
	}
	raw, err := json.Marshal(report)
	require(t, err)
	for _, secret := range []string{hidden, capturePassword, plainData, "router-one"} {
		if strings.Contains(string(raw), secret) {
			t.Fatal("report contains content")
		}
	}
	require(t, r.Close())
	if !reflect.DeepEqual(before, hashes(t, f.dir)) {
		t.Fatal("validation changed source files or modes")
	}
	// A reused device ID must not rebind or hide detached certificate history.
	mutate(t, f.dir, `PRAGMA foreign_keys=ON; DELETE FROM devices WHERE id=1; INSERT INTO devices(id,name,address,instance_id,created_at,updated_at) VALUES (1,'replacement','192.0.2.99','aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa','2026-10-01T00:00:00Z','2026-10-01T00:00:00Z')`)
	r = open(t, f, DefaultLimits())
	report, err = r.VerifyHistory(context.Background(), 9, certcontainer.MaxBytes)
	require(t, err)
	if report.CertificateBackups != 2 || report.BinaryBackups != 1 || report.PlainSnapshots != 1 || report.SensitiveSnapshots != 0 {
		t.Fatal("detached history lost", report)
	}
}

func TestHistoryRejectsOldCorruption(t *testing.T) {
	base := seedCertificates(t)
	cases := []struct {
		name, query string
		args        []any
	}{
		{"old raw text", `UPDATE config_snapshots SET raw_zstd=? WHERE id=1`, []any{[]byte(hidden)}},
		{"old canonical text", `UPDATE config_snapshots SET canon_zstd=? WHERE id=1`, []any{snapshot.Compress(hidden)}},
		{"old canonical digest", `UPDATE config_snapshots SET canon_sha256=? WHERE id=1`, []any{strings.Repeat("0", 64)}},
		{"binary password", `UPDATE binary_backups SET password_sealed=? WHERE id=1`, []any{[]byte(hidden)}},
		{"binary digest", `UPDATE binary_backups SET sha256=? WHERE id=1`, []any{strings.Repeat("0", 64)}},
		{"binary size", `UPDATE binary_backups SET size_bytes=size_bytes+1 WHERE id=1`, nil},
		{"orphan snapshot", `PRAGMA foreign_keys=OFF; UPDATE config_snapshots SET device_id=999 WHERE id=1`, nil},
		{"unsupported schema", `DELETE FROM schema_migrations WHERE version=(SELECT max(version) FROM schema_migrations)`, nil},
		{"oversized scalar", `UPDATE config_snapshots SET os_version=? WHERE id=1`, []any{strings.Repeat(hidden, 1000)}},
		{"unreadable old certificate", `DROP TRIGGER certificate_capture_immutable; UPDATE certificate_captures SET password_sealed=? WHERE operation_id='` + privateOperation + `'`, []any{[]byte(hidden + hidden)}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := clone(t, base)
			mutate(t, f.dir, tc.query, tc.args...)
			before := hashes(t, f.dir)
			r := open(t, f, DefaultLimits())
			report, err := r.VerifyHistory(context.Background(), 100, certcontainer.MaxBytes)
			if err == nil || report != (HistoryReport{}) || strings.Contains(err.Error(), hidden) {
				t.Fatal("corruption accepted, partial report or secret error", report)
			}
			require(t, r.Close())
			if !reflect.DeepEqual(before, hashes(t, f.dir)) {
				t.Fatal("failed validation changed source")
			}
		})
	}
	// The ordinary export still succeeds when only an older snapshot is bad.
	f := clone(t, base)
	mutate(t, f.dir, `UPDATE config_snapshots SET raw_zstd=? WHERE id=1`, []byte(hidden))
	r := open(t, f, DefaultLimits())
	_, err := r.Read(context.Background(), Selection{DeviceIDs: []int64{1}, Kinds: []Kind{Plain}}, func(Content) error { return nil })
	require(t, err)
	if _, err = r.VerifyHistory(context.Background(), 100, certcontainer.MaxBytes); err == nil {
		t.Fatal("latest-only check concealed corrupt history")
	}
	f = clone(t, base)
	mutate(t, f.dir, `INSERT INTO binary_backups(device_id,taken_at,os_version,blob_id,sha256,size_bytes,backup_password_ref) SELECT device_id,'2030-01-01T00:00:00Z',os_version,blob_id,sha256,size_bytes,? FROM binary_backups WHERE id=1`, secret.BinaryBackupPasswordRefFor(1))
	mutate(t, f.dir, `UPDATE binary_backups SET password_sealed=? WHERE id=1`, []byte(hidden))
	r = open(t, f, DefaultLimits())
	_, err = r.Read(context.Background(), Selection{DeviceIDs: []int64{1}, Kinds: []Kind{Binary}}, func(Content) error { return nil })
	require(t, err)
	if _, err = r.VerifyHistory(context.Background(), 100, certcontainer.MaxBytes); err == nil {
		t.Fatal("healthy latest binary concealed an older corrupt password")
	}
}

func TestHistoryBoundsAndCancellation(t *testing.T) {
	base := seedCertificates(t)
	r := open(t, base, DefaultLimits())
	full, err := r.VerifyHistory(context.Background(), 9, certcontainer.MaxBytes)
	require(t, err)
	for _, tc := range []struct {
		name               string
		limits             Limits
		records, certBytes int64
	}{
		{"record limit", DefaultLimits(), 8, certcontainer.MaxBytes},
		{"zero records", DefaultLimits(), 0, certcontainer.MaxBytes},
		{"certificate limit", DefaultLimits(), 9, 1},
		{"zero certificate limit", DefaultLimits(), 9, 0},
		{"excessive certificate limit", DefaultLimits(), 9, certcontainer.MaxBytes + 1},
		{"total decoded limit", func() Limits { l := DefaultLimits(); l.TotalBytes = full.DecodedBytes - 1; return l }(), 9, certcontainer.MaxBytes},
		{"compressed limit", func() Limits { l := DefaultLimits(); l.CompressedTextBytes = 1; return l }(), 9, certcontainer.MaxBytes},
		{"text expansion limit", func() Limits { l := DefaultLimits(); l.TextBytes = 1; return l }(), 9, certcontainer.MaxBytes},
		{"binary limit", func() Limits { l := DefaultLimits(); l.BinaryBytes = 1; return l }(), 9, certcontainer.MaxBytes},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := open(t, base, tc.limits)
			report, err := r.VerifyHistory(context.Background(), tc.records, tc.certBytes)
			if err == nil || report != (HistoryReport{}) {
				t.Fatal("bound accepted or partial report", report)
			}
		})
	}
	limits := DefaultLimits()
	limits.TotalBytes = full.DecodedBytes
	exact, err := open(t, base, limits).VerifyHistory(context.Background(), 9, certcontainer.MaxBytes)
	require(t, err)
	if exact != full {
		t.Fatal("exact bound changed report")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	report, err := r.VerifyHistory(ctx, 9, certcontainer.MaxBytes)
	if !errors.Is(err, context.Canceled) || report != (HistoryReport{}) {
		t.Fatal("cancellation ignored")
	}
}

func TestHistoryEmptyAndMissingPayload(t *testing.T) {
	f := seed(t)
	mutate(t, f.dir, `DELETE FROM binary_backups; DELETE FROM config_snapshots`)
	report, err := open(t, f, DefaultLimits()).VerifyHistory(context.Background(), 1, certcontainer.MaxBytes)
	require(t, err)
	if report != (HistoryReport{}) {
		t.Fatal("empty history differs")
	}
	f = seed(t)
	require(t, os.Remove(filepath.Join(f.dir, "blobs", f.blobID[:2], f.blobID+".age")))
	report, err = open(t, f, DefaultLimits()).VerifyHistory(context.Background(), 100, certcontainer.MaxBytes)
	if err == nil || report != (HistoryReport{}) {
		t.Fatal("missing blob accepted")
	}
}
