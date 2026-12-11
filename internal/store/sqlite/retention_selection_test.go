package sqlite

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"path/filepath"
	"sync"
	"testing"

	"github.com/BlackVS/gonetik/internal/retention"
)

func TestRetentionSelectionPersistence(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "selection.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	r, err := s.GetRetentionSelection(ctx)
	if err != nil || r.Mode != "legacy" || r.Revision != 0 {
		t.Fatalf("initial: %+v %v", r, err)
	}
	p := retention.Policy{KeepLast: 4, Weekly: 2, Monthly: 3, Yearly: 1, Timezone: "Europe/Kyiv"}
	if _, err := s.SaveRetentionDraft(ctx, p, 0, "operator"); err != nil {
		t.Fatal(err)
	}
	r, err = s.GetRetentionSelection(ctx)
	if err != nil || r.Revision != 0 {
		t.Fatalf("draft selected implicitly: %+v %v", r, err)
	}
	if rev, err := s.SelectRetentionDraft(ctx, 1, 0, "operator"); err != nil || rev != 1 {
		t.Fatalf("select: %d %v", rev, err)
	}
	if _, err := s.SaveRetentionDraft(ctx, retention.Policy{Timezone: "UTC"}, 1, "editor"); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	r, err = s.GetRetentionSelection(ctx)
	if err != nil || r.Mode != "calendar" || r.Revision != 1 || r.DraftRevision != 1 || r.Policy != p || r.UpdatedBy != "operator" || r.UpdatedAt.IsZero() {
		t.Fatalf("restart/draft independence: %+v %v", r, err)
	}
	entries, err := s.ListAudit(ctx, AuditFilter{Action: "retention.selected"})
	if err != nil || len(entries) != 1 || !entries[0].Mutating || entries[0].Actor != "operator" {
		t.Fatalf("audit: %+v %v", entries, err)
	}
	var audited RetentionSelection
	if err := json.Unmarshal([]byte(entries[0].Detail), &audited); err != nil || audited != r {
		t.Fatalf("audit detail: %+v %v", audited, err)
	}
	if rev, err := s.SelectLegacyRetention(ctx, 1, "operator"); err != nil || rev != 2 {
		t.Fatalf("legacy: %d %v", rev, err)
	}
	r, err = s.GetRetentionSelection(ctx)
	if err != nil || r.Mode != "legacy" || r.DraftRevision != 0 || r.Policy != (retention.Policy{Timezone: "UTC"}) {
		t.Fatalf("legacy: %+v %v", r, err)
	}
	d, err := s.GetRetentionDraft(ctx)
	if err != nil || d.Revision != 2 {
		t.Fatalf("draft changed: %+v %v", d, err)
	}
	// All-zero is an explicit keep-all calendar selection, not legacy mode.
	if _, err := s.SelectRetentionDraft(ctx, 2, 2, "operator"); err != nil {
		t.Fatal(err)
	}
	r, err = s.GetRetentionSelection(ctx)
	if err != nil || r.Mode != "calendar" || r.Policy != (retention.Policy{Timezone: "UTC"}) {
		t.Fatalf("keep all: %+v %v", r, err)
	}
}

func TestRetentionSelectionRejectsAndRollsBack(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	p := retention.Policy{KeepLast: 1, Timezone: "UTC"}
	if _, err := s.SelectRetentionDraft(ctx, 1, 0, "operator"); !errors.Is(err, ErrRetentionDraftConflict) {
		t.Fatal(err)
	}
	if _, err := s.SaveRetentionDraft(ctx, p, 0, "operator"); err != nil {
		t.Fatal(err)
	}
	for _, args := range []struct {
		draft, selection int64
		actor            string
	}{{0, 0, "a"}, {-1, 0, "a"}, {1, -1, "a"}, {1, math.MaxInt64, "a"}, {1, 0, " "}} {
		if _, err := s.SelectRetentionDraft(ctx, args.draft, args.selection, args.actor); err == nil {
			t.Fatalf("accepted %+v", args)
		}
	}
	if _, err := s.SelectRetentionDraft(ctx, 2, 0, "operator"); !errors.Is(err, ErrRetentionDraftConflict) {
		t.Fatal(err)
	}
	if _, err := s.SelectRetentionDraft(ctx, 1, 1, "operator"); !errors.Is(err, ErrRetentionSelectionConflict) {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`UPDATE retention_draft SET timezone='Local'`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SelectRetentionDraft(ctx, 1, 0, "operator"); err == nil {
		t.Fatal("invalid policy selected")
	}
	if _, err := s.db.Exec(`UPDATE retention_draft SET timezone='UTC'`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`CREATE TRIGGER reject_selection_audit BEFORE INSERT ON audit_log WHEN NEW.action='retention.selected' BEGIN SELECT RAISE(ABORT, 'test failure'); END`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SelectRetentionDraft(ctx, 1, 0, "operator"); err == nil {
		t.Fatal("audit failure ignored")
	}
	r, err := s.GetRetentionSelection(ctx)
	if err != nil || r.Revision != 0 {
		t.Fatalf("initial rollback: %+v %v", r, err)
	}
	if _, err := s.db.Exec(`DROP TRIGGER reject_selection_audit`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SelectRetentionDraft(ctx, 1, 0, "operator"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SelectLegacyRetention(ctx, 0, "operator"); !errors.Is(err, ErrRetentionSelectionConflict) {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`CREATE TRIGGER reject_selection_audit BEFORE INSERT ON audit_log WHEN NEW.action='retention.selected' BEGIN SELECT RAISE(ABORT, 'test failure'); END`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SelectLegacyRetention(ctx, 1, "operator"); err == nil {
		t.Fatal("legacy audit failure ignored")
	}
	r, err = s.GetRetentionSelection(ctx)
	if err != nil || r.Revision != 1 || r.Mode != "calendar" {
		t.Fatalf("update rollback: %+v %v", r, err)
	}
	if _, err := s.db.Exec(`UPDATE retention_selection SET timezone='Local'`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetRetentionSelection(ctx); err == nil {
		t.Fatal("invalid selection silently accepted")
	}
}

func TestRetentionSelectionConcurrentEditors(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "concurrent.db")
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
	if _, err := a.SaveRetentionDraft(ctx, retention.Policy{KeepLast: 4, Timezone: "UTC"}, 0, "operator"); err != nil {
		t.Fatal(err)
	}
	for _, expected := range []int64{0, 1} {
		start := make(chan struct{})
		var wg sync.WaitGroup
		errs := make([]error, 2)
		for i, s := range []*Store{a, b} {
			wg.Add(1)
			go func(i int, s *Store) {
				defer wg.Done()
				<-start
				errs[i] = nil
				if i == 0 {
					_, errs[i] = s.SelectRetentionDraft(ctx, 1, expected, "a")
				} else {
					_, errs[i] = s.SelectLegacyRetention(ctx, expected, "b")
				}
			}(i, s)
		}
		close(start)
		wg.Wait()
		success, conflict := 0, 0
		for _, err := range errs {
			if err == nil {
				success++
			} else if errors.Is(err, ErrRetentionSelectionConflict) {
				conflict++
			} else {
				t.Fatal(err)
			}
		}
		if success != 1 || conflict != 1 {
			t.Fatalf("concurrent results: %v", errs)
		}
	}
	entries, err := a.ListAudit(ctx, AuditFilter{Action: "retention.selected"})
	if err != nil || len(entries) != 2 {
		t.Fatalf("audit: %d %v", len(entries), err)
	}
}
