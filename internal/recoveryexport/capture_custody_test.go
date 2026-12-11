package recoveryexport

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func captureCustodySeed(t *testing.T) fixture {
	t.Helper()
	f := seedCertificates(t)
	mutate(t, f.dir, `INSERT INTO certificate_capture_files(operation_id,role,name,updated_at) VALUES (?,'probe',?,'2026-10-01T00:00:00Z')`, privateOperation, "gonetik-cert-"+privateOperation+"-probe.p12")
	return f
}

func TestCaptureCustodyPreservesIncompleteAndSource(t *testing.T) {
	f := captureCustodySeed(t)
	// Model the verified-before-publication checkpoint; no production API is
	// called while validation owns the cold copy.
	mutate(t, f.dir, `DROP TRIGGER certificate_capture_transition; DELETE FROM certificate_backups WHERE operation_id=?; UPDATE certificate_captures SET state='verified' WHERE operation_id='11111111111111111111111111111111'`, publicOperation)
	before := hashes(t, f.dir)
	r := open(t, f, DefaultLimits())
	first, err := r.VerifyCaptureCustody(t.Context(), 100, 8<<20)
	require(t, err)
	if first.Captures != 2 || first.Incomplete != 1 || first.RetainedUnpublishedFiles != 1 || first.PendingRemoteCleanup != 3 || first.DecodedBytes <= 0 {
		t.Fatalf("report: %+v", first)
	}
	again, err := r.VerifyCaptureCustody(t.Context(), 100, 8<<20)
	require(t, err)
	if again != first {
		t.Fatal("replay differs")
	}
	require(t, r.Close())
	if !reflect.DeepEqual(before, hashes(t, f.dir)) {
		t.Fatal("validation changed source")
	}
}

func TestCaptureCustodyRejectsBrokenCheckpoints(t *testing.T) {
	base := captureCustodySeed(t)
	for name, query := range map[string]string{
		"missing probe": `DELETE FROM certificate_capture_files WHERE role='probe'`,
		"wrong name":    `DROP TRIGGER certificate_file_identity; UPDATE certificate_capture_files SET name='wrong' WHERE role='probe'`,
		"wrong secret":  `UPDATE certificate_captures SET password_sealed=zeroblob(100) WHERE mode=2`,
		"bad source":    `DROP TRIGGER certificate_capture_immutable; UPDATE certificate_captures SET source_json='{}'`,
		"broken report": `DROP TRIGGER certificate_capture_immutable; UPDATE certificate_captures SET report_json='{}'`,
	} {
		t.Run(name, func(t *testing.T) {
			f := clone(t, base)
			mutate(t, f.dir, query)
			r := open(t, f, DefaultLimits())
			got, err := r.VerifyCaptureCustody(t.Context(), 100, 8<<20)
			if err == nil || got != (CaptureCustodyReport{}) {
				t.Fatal("invalid checkpoint accepted")
			}
		})
	}
}

func TestCaptureCustodyLimitsAndPartial(t *testing.T) {
	f := captureCustodySeed(t)
	p := filepath.Join(f.dir, "blobs", privateOperation[:2], privateOperation+".age.tmp")
	require(t, os.WriteFile(p, []byte("partial"), 0600))
	r := open(t, f, DefaultLimits())
	got, err := r.VerifyCaptureCustody(t.Context(), 100, 8<<20)
	require(t, err)
	if got.PartialFiles != 1 {
		t.Fatal(got)
	}
	if got, err = r.VerifyCaptureCustody(t.Context(), 1, 8<<20); err == nil || got != (CaptureCustodyReport{}) {
		t.Fatal("record limit ignored")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err = r.VerifyCaptureCustody(ctx, 100, 8<<20)
	if !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}
