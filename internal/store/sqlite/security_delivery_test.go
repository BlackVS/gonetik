package sqlite

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/BlackVS/gonetik/internal/domain"
)

func TestSecurityDeliveryRetriesAndDestinationIsolation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "test.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	at := time.Now().UTC()
	id, err := s.CreateDevice(ctx, domain.Device{Name: "router", Address: "router"})
	if err != nil {
		t.Fatal(err)
	}
	claim := func(dest, fp, token string, when time.Time, want bool) {
		t.Helper()
		previous, _, err := s.SecurityDeliveryEvidence(ctx, id, dest)
		if err != nil {
			t.Fatal(err)
		}
		got, err := s.ClaimSecurityDelivery(ctx, id, dest, fp, `{}`, previous, token, when)
		if err != nil || got != want {
			t.Fatalf("claim %s: %v %v", token, got, err)
		}
	}
	claim("email", "", "initial", at, false)
	claim("email", "finding-a", "first", at, true)
	claim("email", "finding-a", "overlap", at.Add(time.Second), false)
	if err = s.FinishSecurityDelivery(ctx, id, "email", "first", false); err != nil {
		t.Fatal(err)
	}
	claim("email", "finding-a", "retry", at.Add(2*time.Second), true)
	if err = s.FinishSecurityDelivery(ctx, id, "email", "retry", true); err != nil {
		t.Fatal(err)
	}
	claim("email", "finding-a", "duplicate", at.Add(3*time.Second), false)
	claim("telegram", "finding-a", "other", at.Add(3*time.Second), true)
	if err = s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	claim("email", "finding-a", "after-restart", at.Add(time.Minute), false)
	claim("telegram", "finding-a", "expired", at.Add(4*time.Minute), true)
	if err = s.FinishSecurityDelivery(ctx, id, "telegram", "other", true); err == nil {
		t.Fatal("stale worker acknowledged replacement")
	}
	claim("email", "", "resolution", at.Add(4*time.Minute), true)
	if err = s.FinishSecurityDelivery(ctx, id, "email", "resolution", true); err != nil {
		t.Fatal(err)
	}
	claim("email", "", "same-clean", at.Add(5*time.Minute), false)
}

func TestSecurityDeliveryEvidenceIsAcknowledgedAndCompared(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	id, err := s.CreateDevice(ctx, domain.Device{Name: "router", Address: "router"})
	if err != nil {
		t.Fatal(err)
	}
	at := time.Now()
	claim := func(fp, evidence, previous, token string, want bool) {
		t.Helper()
		ok, err := s.ClaimSecurityDelivery(ctx, id, "email", fp, evidence, previous, token, at)
		if err != nil || ok != want {
			t.Fatalf("claim: %v %v", ok, err)
		}
	}
	assert := func(wantFP, wantEvidence string) {
		t.Helper()
		fp, evidence, err := s.SecurityDeliveryEvidence(ctx, id, "email")
		if err != nil || fp != wantFP || evidence != wantEvidence {
			t.Fatalf("baseline: %q %q %v", fp, evidence, err)
		}
	}
	claim("a", `{"cve:a":"a"}`, "", "first", true)
	if err = s.FinishSecurityDelivery(ctx, id, "email", "first", true); err != nil {
		t.Fatal(err)
	}
	assert("a", `{"cve:a":"a"}`)
	claim("b", `{"cve:b":"b"}`, "a", "failed", true)
	if err = s.FinishSecurityDelivery(ctx, id, "email", "failed", false); err != nil {
		t.Fatal(err)
	}
	assert("a", `{"cve:a":"a"}`)
	claim("b", `{"cve:b":"b"}`, "a", "retry", true)
	if err = s.FinishSecurityDelivery(ctx, id, "email", "retry", true); err != nil {
		t.Fatal(err)
	}
	assert("b", `{"cve:b":"b"}`)
	claim("", `{}`, "a", "stale-recovery", false)
	assert("b", `{"cve:b":"b"}`)
}
