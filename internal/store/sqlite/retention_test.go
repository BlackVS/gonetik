package sqlite

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"slices"
	"sync"
	"testing"

	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/retention"
)

func TestRetentionDraftPersistenceAndAudit(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "retention.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	d, err := s.GetRetentionDraft(ctx)
	if err != nil || d.Revision != 0 {
		t.Fatalf("initial draft: %+v %v", d, err)
	}
	p := retention.Policy{KeepLast: 4, Weekly: 2, Monthly: 3, Yearly: 1, Timezone: "Europe/Kyiv"}
	if rev, err := s.SaveRetentionDraft(ctx, p, 0, "operator"); err != nil || rev != 1 {
		t.Fatalf("save: %d %v", rev, err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	d, err = s.GetRetentionDraft(ctx)
	if err != nil || d.Revision != 1 || d.Policy != p || d.UpdatedBy != "operator" || d.UpdatedAt.IsZero() {
		t.Fatalf("reopened: %+v %v", d, err)
	}
	if _, err := s.SaveRetentionDraft(ctx, p, 0, "other"); !errors.Is(err, ErrRetentionDraftConflict) {
		t.Fatal(err)
	}
	// All-zero counts are a valid draft; this does not enable any cleanup.
	if _, err := s.SaveRetentionDraft(ctx, retention.Policy{Timezone: "UTC"}, 1, "operator"); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []retention.Policy{{Timezone: "UTC", Weekly: -1}, {Timezone: "Local"}} {
		if _, err := s.SaveRetentionDraft(ctx, bad, 2, "operator"); err == nil {
			t.Fatal("invalid draft accepted")
		}
	}
	entries, err := s.ListAudit(ctx, AuditFilter{Action: "retention.draft_saved"})
	if err != nil || len(entries) != 2 || entries[0].Actor != "operator" || !entries[0].Mutating {
		t.Fatalf("audit: %+v %v", entries, err)
	}
	if _, err := s.db.Exec(`CREATE TRIGGER reject_retention_audit BEFORE INSERT ON audit_log BEGIN SELECT RAISE(ABORT, 'test failure'); END`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SaveRetentionDraft(ctx, p, 2, "operator"); err == nil {
		t.Fatal("audit failure ignored")
	}
	d, err = s.GetRetentionDraft(ctx)
	if err != nil || d.Revision != 2 || d.Policy.KeepLast != 0 {
		t.Fatalf("audit rollback: %+v %v", d, err)
	}
}

func TestRetentionDraftConcurrentEditors(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "editors.db")
	a, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	b, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	for _, expected := range []int64{0, 1} {
		var wg sync.WaitGroup
		start := make(chan struct{})
		errs := make([]error, 2)
		for i, s := range []*Store{a, b} {
			wg.Add(1)
			go func(i int, s *Store) {
				defer wg.Done()
				<-start
				_, errs[i] = s.SaveRetentionDraft(ctx, retention.Policy{KeepLast: i + 1, Timezone: "UTC"}, expected, fmt.Sprintf("editor%d", i))
			}(i, s)
		}
		close(start)
		wg.Wait()
		success, conflict := 0, 0
		for _, err := range errs {
			if err == nil {
				success++
			} else if errors.Is(err, ErrRetentionDraftConflict) {
				conflict++
			} else {
				t.Fatal(err)
			}
		}
		if success != 1 || conflict != 1 {
			t.Fatalf("results: %v", errs)
		}
	}
	entries, err := a.ListAudit(ctx, AuditFilter{Action: "retention.draft_saved"})
	if err != nil || len(entries) != 2 {
		t.Fatalf("audit count %d: %v", len(entries), err)
	}
}

func TestRetentionInventoryCompleteAndReadOnly(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	dev, err := s.CreateDevice(ctx, domain.Device{Name: "retention", Address: "example.invalid"})
	if err != nil {
		t.Fatal(err)
	}
	var firstText, firstBinary int64
	for i := 0; i < 105; i++ {
		id, err := s.InsertSnapshot(ctx, domain.ConfigSnapshot{DeviceID: dev, Sensitive: i%2 == 0}, []byte("opaque raw"), []byte("opaque canon"))
		if err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			firstText = id
		}
		id, err = s.InsertBinaryBackup(ctx, domain.BinaryBackup{DeviceID: dev, BlobID: fmt.Sprintf("blob%d", i)}, "private", []byte("opaque secret"))
		if err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			firstBinary = id
		}
	}
	plan, err := s.CreateChangePlan(ctx, domain.ChangePlan{Title: "protect", Script: "x"}, []int64{dev})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetChangePlanDeviceResult(ctx, plan, dev, domain.ChangeDevApplied, firstText, firstBinary, "", ""); err != nil {
		t.Fatal(err)
	}
	p := retention.Policy{KeepLast: 1, Timezone: "UTC"}
	out, err := s.PreviewRetention(ctx, p)
	if err != nil {
		t.Fatal(err)
	}
	if len(out) != 210 {
		t.Fatalf("truncated inventory: %d", len(out))
	}
	protected, kept := 0, 0
	for _, d := range out {
		if d.Keep {
			kept++
		}
		if slices.Contains(d.Reasons, "rollback_reference") {
			protected++
			if !d.Keep {
				t.Fatal("rollback artifact removed")
			}
		}
	}
	if protected != 2 || kept != 5 {
		t.Fatalf("protected=%d kept=%d", protected, kept)
	}
	again, err := s.PreviewRetention(ctx, p)
	if err != nil || !reflect.DeepEqual(out, again) {
		t.Fatalf("preview changed inventory: %v", err)
	}
	var raw []byte
	if err := s.db.QueryRow(`SELECT raw_zstd FROM config_snapshots WHERE id=?`, firstText).Scan(&raw); err != nil || string(raw) != "opaque raw" {
		t.Fatalf("backup altered: %q %v", raw, err)
	}
	// References are refreshed on each preview, never cached.
	if err := s.SetChangePlanDeviceResult(ctx, plan, dev, domain.ChangeDevApplied, 0, 0, "", ""); err != nil {
		t.Fatal(err)
	}
	latest, err := s.PreviewRetention(ctx, p)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range latest {
		if d.Artifact.RollbackReferenced {
			t.Fatal("stale protection")
		}
	}
	if _, err := s.db.Exec(`UPDATE config_snapshots SET taken_at='invalid' WHERE id=?`, firstText); err != nil {
		t.Fatal(err)
	}
	if partial, err := s.PreviewRetention(ctx, p); err == nil || partial != nil {
		t.Fatal("invalid timestamp produced decisions")
	}
}

func TestRetentionPreviewRejectsDanglingReference(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	dev, err := s.CreateDevice(ctx, domain.Device{Name: "r", Address: "example.invalid"})
	if err != nil {
		t.Fatal(err)
	}
	plan, err := s.CreateChangePlan(ctx, domain.ChangePlan{Title: "p", Script: "x"}, []int64{dev})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetChangePlanDeviceResult(ctx, plan, dev, domain.ChangeDevApplied, 9999, 0, "", ""); err != nil {
		t.Fatal(err)
	}
	if out, err := s.PreviewRetention(ctx, retention.Policy{KeepLast: 1, Timezone: "UTC"}); err == nil || out != nil {
		t.Fatal("dangling reference accepted")
	}
}

func TestRetentionPreviewRejectsInvalidMetadata(t *testing.T) {
	for _, tc := range []struct{ name, corrupt string }{
		{"export mode", `UPDATE config_snapshots SET sensitive=2`},
		{"binary timestamp", `UPDATE binary_backups SET taken_at='invalid'`},
		{"binary reference", `UPDATE change_plan_devices SET pre_binary_backup_id=9999`},
		{"cross-device reference", `UPDATE change_plan_devices SET pre_snapshot_id=(SELECT id FROM config_snapshots LIMIT 1)`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := openTest(t)
			ctx := context.Background()
			one, err := s.CreateDevice(ctx, domain.Device{Name: "one", Address: "example.invalid"})
			if err != nil {
				t.Fatal(err)
			}
			two, err := s.CreateDevice(ctx, domain.Device{Name: "two", Address: "example.invalid"})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := s.InsertSnapshot(ctx, domain.ConfigSnapshot{DeviceID: one}, []byte("x"), []byte("x")); err != nil {
				t.Fatal(err)
			}
			if _, err := s.InsertBinaryBackup(ctx, domain.BinaryBackup{DeviceID: one, BlobID: "b"}, "", nil); err != nil {
				t.Fatal(err)
			}
			if _, err := s.CreateChangePlan(ctx, domain.ChangePlan{Title: "p", Script: "x"}, []int64{two}); err != nil {
				t.Fatal(err)
			}
			if _, err := s.db.Exec(tc.corrupt); err != nil {
				t.Fatal(err)
			}
			if out, err := s.PreviewRetention(ctx, retention.Policy{Timezone: "UTC"}); err == nil || out != nil {
				t.Fatalf("accepted invalid metadata: %v %v", out, err)
			}
		})
	}
}
