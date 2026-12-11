package sqlite

import (
	"context"
	"testing"
	"time"

	"github.com/BlackVS/gonetik/internal/domain"
)

func TestDeclaredFactsCRUD(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()

	f := domain.DeclaredFact{
		Scope: domain.FactDevice, Subject: "rb5009", Kind: domain.KindAuditAck,
		Key: "default-service-listening", Reason: "reverse-proxy is used on purpose here",
		DeclaredBy: "vvs",
	}
	if err := s.SetDeclaredFact(ctx, f); err != nil {
		t.Fatal(err)
	}

	// Re-declaring the same (scope,subject,kind,key) updates in place, not
	// duplicates.
	f.Reason = "still deliberate, reviewed 2026-07"
	if err := s.SetDeclaredFact(ctx, f); err != nil {
		t.Fatal(err)
	}
	got, err := s.ListDeclaredFacts(ctx, domain.FactDevice, "rb5009")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Fatalf("re-declaring produced %d rows, want 1 (upsert)", len(got))
	}
	if got[0].Reason != "still deliberate, reviewed 2026-07" {
		t.Fatalf("reason not updated: %q", got[0].Reason)
	}
	if got[0].DeclaredAt.IsZero() {
		t.Fatal("declared_at not recorded")
	}

	// A different device is a different subject.
	other := f
	other.Subject = "ccr-am-1"
	if err := s.SetDeclaredFact(ctx, other); err != nil {
		t.Fatal(err)
	}
	all, _ := s.ListDeclaredFacts(ctx, "", "")
	if len(all) != 2 {
		t.Fatalf("two devices, %d facts", len(all))
	}

	// Delete restores the finding to active.
	ok, err := s.DeleteDeclaredFact(ctx, domain.FactDevice, "rb5009", domain.KindAuditAck, "default-service-listening")
	if err != nil || !ok {
		t.Fatalf("delete: ok=%v err=%v", ok, err)
	}
	if ok, _ := s.DeleteDeclaredFact(ctx, domain.FactDevice, "rb5009", domain.KindAuditAck, "default-service-listening"); ok {
		t.Fatal("second delete reported a removal that did not happen")
	}
}

// TestActiveAuditAcksExcludesExpired is the perishability guarantee: an
// acceptance with a deadline stops muting the finding once it lapses, so a
// temporary "accepted for now" cannot silently become permanent.
func TestActiveAuditAcksExcludesExpired(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()

	live := domain.DeclaredFact{
		Scope: domain.FactDevice, Subject: "r1", Kind: domain.KindAuditAck,
		Key: "rule-live", Reason: "ok", DeclaredBy: "op", ExpiresAt: time.Now().Add(time.Hour),
	}
	expired := domain.DeclaredFact{
		Scope: domain.FactDevice, Subject: "r1", Kind: domain.KindAuditAck,
		Key: "rule-expired", Reason: "was ok", DeclaredBy: "op", ExpiresAt: time.Now().Add(-time.Hour),
	}
	standing := domain.DeclaredFact{
		Scope: domain.FactDevice, Subject: "r1", Kind: domain.KindAuditAck,
		Key: "rule-standing", Reason: "always ok", DeclaredBy: "op",
	}
	for _, f := range []domain.DeclaredFact{live, expired, standing} {
		if err := s.SetDeclaredFact(ctx, f); err != nil {
			t.Fatal(err)
		}
	}

	acks, err := s.ActiveAuditAcks(ctx, "r1")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := acks["rule-live"]; !ok {
		t.Fatal("a live ack was excluded")
	}
	if _, ok := acks["rule-standing"]; !ok {
		t.Fatal("a standing (no-expiry) ack was excluded")
	}
	if _, ok := acks["rule-expired"]; ok {
		t.Fatal("an EXPIRED ack still muted the finding — a temporary acceptance became permanent")
	}
}
