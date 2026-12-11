package recoveryexport

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"github.com/BlackVS/gonetik/internal/blob"
	"github.com/BlackVS/gonetik/internal/secret"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
)

type custodyFixture struct {
	fixture
	op, staged, reserved, removed string
}

func custodySeed(t *testing.T) custodyFixture {
	t.Helper()
	f := custodyFixture{fixture: fixture{dir: t.TempDir()}}
	s, err := sqlite.Open(filepath.Join(f.dir, "gonetik.db"))
	require(t, err)
	t.Cleanup(func() { _ = s.Close() })
	ctx, release, err := s.AcquireRecovery(t.Context())
	require(t, err)
	defer release()
	box, err := secret.LoadOrCreate(filepath.Join(f.dir, "master.key"))
	require(t, err)
	_, err = blob.New(filepath.Join(f.dir, "blobs"), box)
	require(t, err)
	bs, err := blob.New(filepath.Join(f.dir, "recovery", "blobs"), box)
	require(t, err)
	f.op, err = s.CreateRecoveryOperation(ctx)
	require(t, err)
	f.staged, err = s.ReserveRecoveryFile(ctx, f.op, 1)
	require(t, err)
	_, err = bs.Put(f.staged, strings.NewReader(hidden))
	require(t, err)
	h := sha256.Sum256([]byte(hidden))
	require(t, s.StageRecoveryFile(ctx, f.op, 1, f.staged, int64(len(hidden)), hex.EncodeToString(h[:])))
	f.reserved, err = s.ReserveRecoveryFile(ctx, f.op, 1)
	require(t, err)
	removedOp, err := s.CreateRecoveryOperation(ctx)
	require(t, err)
	f.removed, err = s.ReserveRecoveryFile(ctx, removedOp, 1)
	require(t, err)
	require(t, s.StartRecoveryCleanup(ctx, removedOp, 1, "failed"))
	require(t, s.AcknowledgeRecoveryRemoval(ctx, removedOp, 2, f.removed))
	require(t, s.FinishRecoveryCleanup(ctx, removedOp, 2))
	release()
	require(t, s.Close())
	partial := custodyPath(f, f.reserved) + ".tmp"
	require(t, os.MkdirAll(filepath.Dir(partial), 0700))
	require(t, os.WriteFile(partial, []byte("interrupted ciphertext"), 0600))
	return f
}

func custodyPath(f custodyFixture, id string) string {
	return filepath.Join(f.dir, "recovery", "blobs", id[:2], id+".age")
}

func custodyBudget() CustodyLimits { return CustodyLimits{100, 100, 1 << 20, 2 << 20, 1 << 20} }

func TestRecoveryFileCustodyCompleteAndUnchanged(t *testing.T) {
	f := custodySeed(t)
	before := hashes(t, f.dir)
	r := open(t, f.fixture, DefaultLimits())
	report, err := r.VerifyRecoveryFiles(t.Context(), custodyBudget())
	require(t, err)
	info, err := os.Stat(custodyPath(f, f.staged))
	require(t, err)
	want := CustodyReport{Operations: 2, Reservations: 3, StagedFiles: 1, RemovedFiles: 1, VerifiedFiles: 1, UnverifiedFiles: 1, StoredBytes: info.Size() + int64(len("interrupted ciphertext")), DecodedBytes: int64(len(hidden))}
	if report != want {
		t.Fatalf("unexpected custody report: %+v", report)
	}
	limits := custodyBudget()
	limits.Records, limits.StoredBytes, limits.DecodedBytes = 5, report.StoredBytes, report.DecodedBytes
	again, err := r.VerifyRecoveryFiles(t.Context(), limits)
	require(t, err)
	if again != report {
		t.Fatal("exact limits or replay differ")
	}
	limits.DecodedBytes--
	if got, err := r.VerifyRecoveryFiles(t.Context(), limits); err == nil || got != (CustodyReport{}) {
		t.Fatal("decoded byte limit ignored")
	}
	require(t, r.Close())
	if !reflect.DeepEqual(before, hashes(t, f.dir)) {
		t.Fatal("custody validation changed source")
	}
}

func TestRecoveryFileCustodyRejectsCorruption(t *testing.T) {
	base := custodySeed(t)
	cases := map[string]func(custodyFixture){
		"missing staged": func(f custodyFixture) { require(t, os.Remove(custodyPath(f, f.staged))) },
		"bad ciphertext": func(f custodyFixture) { require(t, os.WriteFile(custodyPath(f, f.staged), []byte(hidden), 0600)) },
		"truncated ciphertext": func(f custodyFixture) {
			p := custodyPath(f, f.staged)
			b, err := os.ReadFile(p)
			require(t, err)
			require(t, os.WriteFile(p, b[:len(b)-1], 0600))
		},
		"bad hash": func(f custodyFixture) {
			mutate(t, f.dir, `UPDATE recovery_files SET sha256=? WHERE blob_id=?`, strings.Repeat("0", 64), f.staged)
		},
		"short size": func(f custodyFixture) {
			mutate(t, f.dir, `UPDATE recovery_files SET bytes=1 WHERE blob_id=?`, f.staged)
		},
		"long size": func(f custodyFixture) {
			mutate(t, f.dir, `UPDATE recovery_files SET bytes=100 WHERE blob_id=?`, f.staged)
		},
		"missing owner": func(f custodyFixture) {
			mutate(t, f.dir, `DROP TRIGGER recovery_file_identity; UPDATE recovery_files SET operation_id=? WHERE blob_id=?`, strings.Repeat("0", 32), f.staged)
		},
		"invalid identity": func(f custodyFixture) {
			mutate(t, f.dir, `PRAGMA ignore_check_constraints=ON; DROP TRIGGER recovery_file_identity; UPDATE recovery_files SET blob_id='' WHERE blob_id=?`, f.staged)
		},
		"blob identity": func(f custodyFixture) {
			mutate(t, f.dir, `DROP TRIGGER recovery_file_identity; UPDATE recovery_files SET blob_id=CAST(blob_id AS BLOB) WHERE blob_id=?`, f.staged)
		},
		"reserved metadata": func(f custodyFixture) {
			mutate(t, f.dir, `UPDATE recovery_files SET bytes=0,sha256=? WHERE blob_id=?`, strings.Repeat("0", 64), f.reserved)
		},
		"invalid cleanup": func(f custodyFixture) {
			mutate(t, f.dir, `UPDATE recovery_operations SET cleanup_outcome='deleted' WHERE id=?`, f.op)
		},
		"missing namespace": func(f custodyFixture) { mutate(t, f.dir, `DELETE FROM recovery_namespace`) },
		"invalid revision": func(f custodyFixture) {
			mutate(t, f.dir, `UPDATE recovery_operations SET revision='invalid' WHERE id=?`, f.op)
		},
		"wrong key": func(f custodyFixture) {
			require(t, os.WriteFile(filepath.Join(f.dir, "master.key"), []byte(strings.Repeat("w", 32)), 0600))
		},
		"staged temporary": func(f custodyFixture) {
			require(t, os.WriteFile(custodyPath(f, f.staged)+".tmp", []byte("partial"), 0600))
		},
		"unknown file": func(f custodyFixture) {
			require(t, os.WriteFile(filepath.Join(f.dir, "recovery", "unknown"), nil, 0600))
		},
		"unowned file": func(f custodyFixture) {
			p := custodyPath(f, strings.Repeat("a", 32))
			require(t, os.MkdirAll(filepath.Dir(p), 0700))
			require(t, os.WriteFile(p, nil, 0600))
		},
		"removed reappeared": func(f custodyFixture) {
			p := custodyPath(f, f.removed)
			require(t, os.MkdirAll(filepath.Dir(p), 0700))
			require(t, os.WriteFile(p, nil, 0600))
		},
	}
	for name, damage := range cases {
		t.Run(name, func(t *testing.T) {
			f := base
			f.fixture = clone(t, base.fixture)
			damage(f)
			before := hashes(t, f.dir)
			r := open(t, f.fixture, DefaultLimits())
			report, err := r.VerifyRecoveryFiles(t.Context(), custodyBudget())
			if err == nil || report != (CustodyReport{}) || strings.Contains(err.Error(), hidden) || strings.Contains(err.Error(), f.dir) {
				t.Fatal("invalid custody accepted or unsafe report", report, err)
			}
			require(t, r.Close())
			if !reflect.DeepEqual(before, hashes(t, f.dir)) {
				t.Fatal("failed check changed source")
			}
		})
	}
}

func TestRecoveryFileCustodyEmptyTree(t *testing.T) {
	f := fixture{dir: t.TempDir()}
	s, err := sqlite.Open(filepath.Join(f.dir, "gonetik.db"))
	require(t, err)
	box, err := secret.LoadOrCreate(filepath.Join(f.dir, "master.key"))
	require(t, err)
	_, err = blob.New(filepath.Join(f.dir, "blobs"), box)
	require(t, err)
	require(t, s.Close())
	r := open(t, f, DefaultLimits())
	got, err := r.VerifyRecoveryFiles(t.Context(), custodyBudget())
	require(t, err)
	if got != (CustodyReport{}) {
		t.Fatal("empty recovery tree misreported", got)
	}
}

func TestRecoveryFileCustodyInterruptedCleanupAndLimits(t *testing.T) {
	f := custodySeed(t)
	mutate(t, f.dir, `UPDATE recovery_operations SET state='cleaning',cleanup_outcome='cancelled' WHERE id=?`, f.op)
	require(t, os.Remove(custodyPath(f, f.staged)))
	r := open(t, f.fixture, DefaultLimits())
	report, err := r.VerifyRecoveryFiles(t.Context(), custodyBudget())
	require(t, err)
	if report.MissingCleanupFiles != 1 || report.UnverifiedFiles != 1 || report.VerifiedFiles != 0 {
		t.Fatal("interrupted cleanup not retained", report)
	}
	for _, limits := range []CustodyLimits{{}, {4, 100, 1000, 1000, 1000}, {100, 1, 1000, 1000, 1000}, {100, 100, 1, 1000, 1000}, {100, 100, 1000, 1, 1000}} {
		if got, err := r.VerifyRecoveryFiles(t.Context(), limits); err == nil || got != (CustodyReport{}) {
			t.Fatal("custody limit ignored", limits)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if got, err := r.VerifyRecoveryFiles(ctx, custodyBudget()); !errors.Is(err, context.Canceled) || got != (CustodyReport{}) {
		t.Fatal("cancellation not preserved", err)
	}
}

func TestRecoveryFileCustodyRefusesSymlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink privilege varies on Windows; exercised on Linux")
	}
	f := custodySeed(t)
	p := custodyPath(f, f.staged)
	target := filepath.Join(t.TempDir(), "outside.age")
	require(t, os.Rename(p, target))
	require(t, os.Symlink(target, p))
	r := open(t, f.fixture, DefaultLimits())
	if got, err := r.VerifyRecoveryFiles(t.Context(), custodyBudget()); err == nil || got != (CustodyReport{}) {
		t.Fatal("symlink accepted")
	}
}
