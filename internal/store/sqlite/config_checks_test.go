package sqlite

import (
	"context"
	"fmt"
	"github.com/BlackVS/gonetik/internal/domain"
	"testing"
	"time"
)

func TestConfigChecksCountsPagingAndInvalidation(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	at := time.Now().UTC()
	var ids []int64
	for i := 0; i < 31; i++ {
		id, err := s.CreateDevice(ctx, domain.Device{Name: fmt.Sprintf("router-%02d", i), Address: "192.0.2.1"})
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
		if i == 30 {
			continue
		}
		rev, _ := s.ConfigCheckRevision(ctx, id)
		c := ConfigCheck{DeviceID: id, Revision: rev, RulesVersion: ConfigCheckRulesVersion, CheckedAt: at.Add(-time.Minute), ValidUntil: at.Add(time.Hour), Complete: true, Report: []byte(`{}`)}
		if i < 10 {
			c.High = 1
		} else if i < 20 {
			c.Warnings = 2
		}
		if err = s.SaveConfigCheck(ctx, c); err != nil {
			t.Fatal(err)
		}
	}
	counts, err := s.ConfigCheckCounts(ctx, at)
	if err != nil {
		t.Fatal(err)
	}
	for k, want := range map[string]int{"all": 31, "high": 10, "warnings": 10, "clean": 10, "unavailable": 1, "attention": 20} {
		if counts[k] != want {
			t.Fatalf("%s=%d want %d", k, counts[k], want)
		}
	}
	for filter, want := range counts {
		rows, total, err := s.ConfigChecksPage(ctx, filter, "", at, 7, 0)
		if err != nil || total != want || len(rows) > 7 {
			t.Fatalf("%s total=%d rows=%d err=%v", filter, total, len(rows), err)
		}
	}
	rows, n, err := s.ConfigChecksPage(ctx, "all", "router-30", at, 25, 0)
	if err != nil || n != 1 || rows[0].State != "unavailable" {
		t.Fatalf("search: %v %d %v", rows, n, err)
	}
	// A relevant inventory change invalidates only that device; status does not.
	if _, err = s.db.Exec(`UPDATE devices SET board='new-board' WHERE id=?`, ids[20]); err != nil {
		t.Fatal(err)
	}
	if _, err = s.db.Exec(`UPDATE devices SET status='up' WHERE id=?`, ids[21]); err != nil {
		t.Fatal(err)
	}
	counts, _ = s.ConfigCheckCounts(ctx, at)
	if counts["clean"] != 9 || counts["unavailable"] != 2 {
		t.Fatal(counts)
	}
	// New and removed acknowledgements invalidate the matching device.
	f := domain.DeclaredFact{Scope: domain.FactDevice, Subject: "router-21", Kind: domain.KindAuditAck, Key: "rule"}
	if err = s.SetDeclaredFact(ctx, f); err != nil {
		t.Fatal(err)
	}
	rev, _ := s.ConfigCheckRevision(ctx, ids[21])
	if rev == 0 {
		t.Fatal("ack did not invalidate")
	}
	if _, err = s.DeleteDeclaredFact(ctx, f.Scope, f.Subject, f.Kind, f.Key); err != nil {
		t.Fatal(err)
	}
	after, _ := s.ConfigCheckRevision(ctx, ids[21])
	if after <= rev {
		t.Fatal("ack removal did not invalidate")
	}
	// Time expiry and unknown rule versions cannot remain green.
	counts, _ = s.ConfigCheckCounts(ctx, at.Add(2*time.Hour))
	if counts["unavailable"] != 31 {
		t.Fatal(counts)
	}
	if _, err = s.db.Exec(`UPDATE config_checks SET rules_version=0`); err != nil {
		t.Fatal(err)
	}
	counts, _ = s.ConfigCheckCounts(ctx, at)
	if counts["unavailable"] != 31 {
		t.Fatal(counts)
	}
}

func TestConfigCheckPublicationRejectsChangedOrOlderInputs(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	id, _ := s.CreateDevice(ctx, domain.Device{Name: "router", Address: "x"})
	at := time.Now().UTC()
	c := ConfigCheck{DeviceID: id, RulesVersion: ConfigCheckRulesVersion, CheckedAt: at, ValidUntil: at.Add(time.Hour), Complete: true, Report: []byte(`{}`)}
	if err := s.SaveConfigCheck(ctx, c); err != nil {
		t.Fatal(err)
	}
	c.CheckedAt = at.Add(-time.Second)
	if s.SaveConfigCheck(ctx, c) == nil {
		t.Fatal("older completion replaced newer result")
	}
	c.CheckedAt = at.Add(time.Second)
	if _, err := s.db.Exec(`UPDATE devices SET name='renamed' WHERE id=?`, id); err != nil {
		t.Fatal(err)
	}
	if s.SaveConfigCheck(ctx, c) == nil {
		t.Fatal("changed inputs accepted")
	}
	got, err := s.ConfigCheck(ctx, id)
	if err != nil || !got.CheckedAt.Equal(at) {
		t.Fatalf("old result lost: %+v %v", got, err)
	}
}

func TestConfigCheckFailedPublicationInvalidatesPriorResult(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	id, err := s.CreateDevice(ctx, domain.Device{Name: "router", Address: "x"})
	if err != nil {
		t.Fatal(err)
	}
	old, _, err := s.EnqueueRun(ctx, domain.JobConfigAudit, id, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.MarkRunning(ctx, old); err != nil {
		t.Fatal(err)
	}
	at := time.Now().UTC()
	c := ConfigCheck{DeviceID: id, RunID: old, RulesVersion: ConfigCheckRulesVersion, CheckedAt: at, ValidUntil: at.Add(time.Hour), Complete: true, Report: []byte(`{}`)}
	if err = s.SaveConfigCheck(ctx, c); err != nil {
		t.Fatal(err)
	}
	if err = s.FinishRun(ctx, old, domain.JobState("succeeded"), "", ""); err != nil {
		t.Fatal(err)
	}
	next, _, err := s.EnqueueRun(ctx, domain.JobConfigAudit, id, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.MarkRunning(ctx, next); err != nil {
		t.Fatal(err)
	}
	// A failed save leaves the old report, but recording the failed job invalidates it.
	if _, err = s.db.Exec(`CREATE TRIGGER fail_check_write BEFORE INSERT ON config_checks BEGIN SELECT RAISE(FAIL,'write failed'); END`); err != nil {
		t.Fatal(err)
	}
	c.RunID = next
	c.CheckedAt = at.Add(time.Second)
	if s.SaveConfigCheck(ctx, c) == nil {
		t.Fatal("publication should fail")
	}
	if err = s.FinishRun(ctx, next, domain.JobState("failed"), "", "write failed"); err != nil {
		t.Fatal(err)
	}
	counts, err := s.ConfigCheckCounts(ctx, at.Add(2*time.Second))
	if err != nil || counts["unavailable"] != 1 {
		t.Fatalf("failed run remained clean: %v %v", counts, err)
	}
	history, _ := s.ConfigCheck(ctx, id)
	if string(history.Report) != "{}" {
		t.Fatal("lost history")
	}
	if _, err = s.db.Exec(`DROP TRIGGER fail_check_write`); err != nil {
		t.Fatal(err)
	}
	// A later successful run recovers. An older run's failure must not undo it.
	c.CheckedAt = at.Add(3 * time.Second)
	if err = s.SaveConfigCheck(ctx, c); err != nil {
		t.Fatal(err)
	}
	if err = s.FinishRun(ctx, old, domain.JobState("failed"), "", "old completion"); err != nil {
		t.Fatal(err)
	}
	counts, err = s.ConfigCheckCounts(ctx, at.Add(4*time.Second))
	if err != nil || counts["clean"] != 1 {
		t.Fatalf("old failure invalidated new result: %v %v", counts, err)
	}
}

func TestConfigChecksOldCompletenessSemanticsRequireRecheck(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	at := time.Now().UTC()
	id, err := s.CreateDevice(ctx, domain.Device{Name: "old", Address: "unreachable"})
	if err != nil {
		t.Fatal(err)
	}
	revision, err := s.ConfigCheckRevision(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.SaveConfigCheck(ctx, ConfigCheck{DeviceID: id, Revision: revision, RulesVersion: ConfigCheckRulesVersion - 1, CheckedAt: at, ValidUntil: at.Add(time.Hour), Complete: true, Report: []byte(`{}`)}); err != nil {
		t.Fatal(err)
	}
	rows, _, err := s.ConfigChecksPage(ctx, "all", "", at, 25, 0)
	if err != nil || len(rows) != 1 || rows[0].State != "unavailable" {
		t.Fatalf("old assessment counted as clean: %+v %v", rows, err)
	}
}
