package sqlite

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/BlackVS/gonetik/internal/domain"
	"golang.org/x/crypto/ssh"
)

func identityKey(t *testing.T) ssh.PublicKey {
	t.Helper()
	p, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	k, err := ssh.NewPublicKey(p)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestSSHIdentityReplacement(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	id, err := s.CreateDevice(ctx, domain.Device{Name: "fixture", Address: "192.0.2.1"})
	if err != nil {
		t.Fatal(err)
	}
	dev, _ := s.GetDevice(ctx, id)
	old, next, other := identityKey(t), identityKey(t), identityKey(t)
	observe := func(k ssh.PublicKey) string {
		t.Helper()
		p, err := s.ObserveHostKey(ctx, dev, k)
		if err != nil {
			t.Fatal(err)
		}
		return p.PinnedKey
	}
	raw := func(k ssh.PublicKey) string { return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k))) }
	if observe(old) != raw(old) {
		t.Fatal("TOFU did not pin")
	}
	if observe(next) != raw(old) {
		t.Fatal("mismatch replaced pin")
	}
	c, err := s.SSHIdentityChange(ctx, id)
	if err != nil || c == nil {
		t.Fatalf("evidence: %+v %v", c, err)
	}
	if c.OldFingerprint != ssh.FingerprintSHA256(old) || c.NewFingerprint != ssh.FingerprintSHA256(next) {
		t.Fatal(c)
	}
	observe(next)
	same, _ := s.SSHIdentityChange(ctx, id)
	if same.Token != c.Token {
		t.Fatal("same candidate invalidates confirmation")
	}
	observe(other)
	observe(next)
	if err := s.TrustSSHIdentity(ctx, id, c.Token, "test"); !errors.Is(err, ErrSSHIdentityChanged) {
		t.Fatalf("ABA candidate accepted: %v", err)
	}
	c, _ = s.SSHIdentityChange(ctx, id)
	if err := s.TrustSSHIdentity(ctx, id, c.Token, "test"); err != nil {
		t.Fatal(err)
	}
	pin, _ := s.KnownHostKey(ctx, id)
	if pin != raw(next) {
		t.Fatal("wrong pin")
	}
	if c, err := s.SSHIdentityChange(ctx, id); err != nil || c != nil {
		t.Fatalf("warning after trust: %+v %v", c, err)
	}
	var actor, detail string
	if err := s.db.QueryRow(`SELECT actor,detail FROM audit_log WHERE action='device.trust-hostkey'`).Scan(&actor, &detail); err != nil {
		t.Fatal(err)
	}
	if actor != "test" || !strings.Contains(detail, ssh.FingerprintSHA256(old)) || !strings.Contains(detail, ssh.FingerprintSHA256(next)) {
		t.Fatal("audit incomplete")
	}
	if err := s.TrustSSHIdentity(ctx, id, c.Token, "test"); !errors.Is(err, ErrSSHIdentityChanged) {
		t.Fatal("replay accepted")
	}
	observe(other)
	c, _ = s.SSHIdentityChange(ctx, id)
	// A trusted key seen again clears evidence, and invalidates its confirmation.
	observe(next)
	if err := s.TrustSSHIdentity(ctx, id, c.Token, "test"); !errors.Is(err, ErrSSHIdentityChanged) {
		t.Fatal("recovered key evidence accepted")
	}
}

func TestSSHIdentityStaleEndpointAndPin(t *testing.T) {
	for _, mutation := range []string{"endpoint", "pin", "unpin"} {
		t.Run(mutation, func(t *testing.T) {
			ctx := context.Background()
			s := openTest(t)
			id, err := s.CreateDevice(ctx, domain.Device{Name: "fixture", Address: "192.0.2.1"})
			if err != nil {
				t.Fatal(err)
			}
			dev, _ := s.GetDevice(ctx, id)
			old, next := identityKey(t), identityKey(t)
			if _, err = s.ObserveHostKey(ctx, dev, old); err != nil {
				t.Fatal(err)
			}
			if _, err = s.ObserveHostKey(ctx, dev, next); err != nil {
				t.Fatal(err)
			}
			c, _ := s.SSHIdentityChange(ctx, id)
			switch mutation {
			case "endpoint":
				err = s.SetDeviceAddress(ctx, id, "192.0.2.2", 22)
			case "pin":
				err = s.PinHostKey(ctx, id, old.Type(), strings.TrimSpace(string(ssh.MarshalAuthorizedKey(old))), ssh.FingerprintSHA256(old))
			case "unpin":
				err = s.UnpinHostKey(ctx, id)
			}
			if err != nil {
				t.Fatal(err)
			}
			if err = s.TrustSSHIdentity(ctx, id, c.Token, "test"); !errors.Is(err, ErrSSHIdentityChanged) {
				t.Fatalf("stale confirmation: %v", err)
			}
			if mutation == "endpoint" {
				if _, err = s.ObserveHostKey(ctx, dev, next); !errors.Is(err, ErrSSHDeviceChanged) {
					t.Fatalf("stale dial accepted: %v", err)
				}
			}
		})
	}
}

func TestSSHIdentityAuditFailureKeepsOldTrust(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	id, err := s.CreateDevice(ctx, domain.Device{Name: "fixture", Address: "192.0.2.1"})
	if err != nil {
		t.Fatal(err)
	}
	dev, _ := s.GetDevice(ctx, id)
	old, replacement := identityKey(t), identityKey(t)
	if _, err = s.ObserveHostKey(ctx, dev, old); err != nil {
		t.Fatal(err)
	}
	if _, err = s.ObserveHostKey(ctx, dev, replacement); err != nil {
		t.Fatal(err)
	}
	c, _ := s.SSHIdentityChange(ctx, id)
	if _, err = s.db.Exec(`CREATE TRIGGER reject_trust_audit BEFORE INSERT ON audit_log WHEN NEW.action='device.trust-hostkey' BEGIN SELECT RAISE(ABORT,'audit unavailable'); END`); err != nil {
		t.Fatal(err)
	}
	if err = s.TrustSSHIdentity(ctx, id, c.Token, "test"); err == nil {
		t.Fatal("audit failure was ignored")
	}
	got, _ := s.KnownHostKey(ctx, id)
	if got != strings.TrimSpace(string(ssh.MarshalAuthorizedKey(old))) {
		t.Fatal("failed transaction changed trust")
	}
	current, _ := s.SSHIdentityChange(ctx, id)
	if current == nil || current.Token != c.Token {
		t.Fatal("failed transaction lost candidate")
	}
}

func TestSSHIdentityOversizedCandidateInvalidatesConfirmation(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	id, err := s.CreateDevice(ctx, domain.Device{Name: "fixture", Address: "192.0.2.1"})
	if err != nil {
		t.Fatal(err)
	}
	dev, _ := s.GetDevice(ctx, id)
	old, next := identityKey(t), identityKey(t)
	if _, err = s.ObserveHostKey(ctx, dev, old); err != nil {
		t.Fatal(err)
	}
	if _, err = s.ObserveHostKey(ctx, dev, next); err != nil {
		t.Fatal(err)
	}
	c, _ := s.SSHIdentityChange(ctx, id)
	_, private, _ := ed25519.GenerateKey(rand.Reader)
	signer, _ := ssh.NewSignerFromKey(private)
	cert := &ssh.Certificate{Key: next, CertType: ssh.HostCert, KeyId: strings.Repeat("x", 20000), ValidBefore: ssh.CertTimeInfinity}
	if err = cert.SignCert(rand.Reader, signer); err != nil {
		t.Fatal(err)
	}
	if _, err = ssh.ParsePublicKey(cert.Marshal()); err != nil {
		t.Fatal(err)
	}
	if _, err = s.ObserveHostKey(ctx, dev, cert); err == nil {
		t.Fatal("oversized evidence accepted")
	}
	if err = s.TrustSSHIdentity(ctx, id, c.Token, "test"); !errors.Is(err, ErrSSHIdentityChanged) {
		t.Fatalf("stale confirmation: %v", err)
	}
	pin, _ := s.KnownHostKey(ctx, id)
	if pin != strings.TrimSpace(string(ssh.MarshalAuthorizedKey(old))) {
		t.Fatal("old pin changed")
	}
}

func TestSSHIdentityLockPlans(t *testing.T) {
	s := openTest(t)
	for name, query := range map[string]string{"observe": observeSSHDeviceLock, "trust": trustSSHDeviceLock} {
		t.Run(name, func(t *testing.T) {
			args := []any{1}
			if name == "observe" {
				args = append(args, "192.0.2.1", 22, "routeros", "fixture")
			}
			rows, err := s.db.Query("EXPLAIN QUERY PLAN "+query, args...)
			if err != nil {
				t.Fatal(err)
			}
			defer rows.Close()
			count := 0
			for rows.Next() {
				var id, parent, unused int
				var detail string
				if err = rows.Scan(&id, &parent, &unused, &detail); err != nil {
					t.Fatal(err)
				}
				count++
				if !strings.HasPrefix(detail, "SEARCH devices USING INTEGER PRIMARY KEY") {
					t.Fatalf("lock visits history or another table: %s", detail)
				}
			}
			if err = rows.Err(); err != nil {
				t.Fatal(err)
			}
			if count != 1 {
				t.Fatalf("expected one device lookup, got %d", count)
			}
		})
	}
}

func TestSSHIdentityConcurrentFirstContact(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	id, err := s.CreateDevice(ctx, domain.Device{Name: "fixture", Address: "192.0.2.1"})
	if err != nil {
		t.Fatal(err)
	}
	dev, _ := s.GetDevice(ctx, id)
	type result struct {
		observation HostKeyObservation
		err         error
	}
	results := make(chan result, 2)
	start := make(chan struct{})
	for _, key := range []ssh.PublicKey{identityKey(t), identityKey(t)} {
		go func(k ssh.PublicKey) { <-start; o, err := s.ObserveHostKey(ctx, dev, k); results <- result{o, err} }(key)
	}
	close(start)
	first := 0
	pin := ""
	for range 2 {
		r := <-results
		if r.err != nil {
			t.Fatal(r.err)
		}
		if r.observation.FirstContact {
			first++
		}
		if pin != "" && pin != r.observation.PinnedKey {
			t.Fatal("concurrent first contact overwrote trust")
		}
		pin = r.observation.PinnedKey
	}
	if first != 1 {
		t.Fatalf("first-contact reports: %d", first)
	}
}

func BenchmarkSSHIdentityHistory(b *testing.B) {
	for _, history := range []int{0, 200000} {
		b.Run(fmt.Sprint(history), func(b *testing.B) {
			s, err := Open(filepath.Join(b.TempDir(), "state.db"))
			if err != nil {
				b.Fatal(err)
			}
			defer s.Close()
			ctx := context.Background()
			id, err := s.CreateDevice(ctx, domain.Device{Name: "fixture", Address: "192.0.2.1"})
			if err != nil {
				b.Fatal(err)
			}
			dev, _ := s.GetDevice(ctx, id)
			if history > 0 {
				_, err = s.db.Exec(`WITH RECURSIVE n(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM n WHERE x<?) INSERT INTO job_runs(kind,device_id,state,queued_at) SELECT 'config_backup',?,'succeeded','2026-01-01T00:00:00Z' FROM n`, history, id)
				if err != nil {
					b.Fatal(err)
				}
			}
			pub, _, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				b.Fatal(err)
			}
			key, err := ssh.NewPublicKey(pub)
			if err != nil {
				b.Fatal(err)
			}
			if _, err = s.ObserveHostKey(ctx, dev, key); err != nil {
				b.Fatal(err)
			}
			b.ResetTimer()
			for range b.N {
				if _, err = s.ObserveHostKey(ctx, dev, key); err != nil {
					b.Fatal(err)
				}
			}
			b.StopTimer()
		})
	}
}
