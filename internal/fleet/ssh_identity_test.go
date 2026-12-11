package fleet

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"

	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
	"golang.org/x/crypto/ssh"
)

func TestHostKeyMismatchRecordsButRefuses(t *testing.T) {
	ctx := context.Background()
	s, err := sqlite.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	id, err := s.CreateDevice(ctx, domain.Device{Name: "fixture", Address: "192.0.2.1"})
	if err != nil {
		t.Fatal(err)
	}
	dev, _ := s.GetDevice(ctx, id)
	key := func() ssh.PublicKey {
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
	old, next := key(), key()
	var logs bytes.Buffer
	m := Manager{Store: s, Logger: slog.New(slog.NewJSONHandler(&logs, nil))}
	cb := m.hostKeyCallback(ctx, dev)
	if err := cb("192.0.2.1:22", nil, old); err != nil {
		t.Fatal(err)
	}
	if err := cb("192.0.2.1:22", nil, next); err == nil || !strings.Contains(err.Error(), "host key mismatch") {
		t.Fatalf("mismatch: %v", err)
	}
	if !strings.Contains(logs.String(), "host key pinned (TOFU)") || !strings.Contains(logs.String(), ssh.FingerprintSHA256(old)) {
		t.Fatal("first trust not logged")
	}
	logs.Reset()
	if err := cb("192.0.2.1:22", nil, old); err != nil {
		t.Fatal(err)
	}
	if logs.Len() != 0 {
		t.Fatal("ordinary reconnect reported first trust")
	}
	if err := cb("192.0.2.1:22", nil, next); err == nil {
		t.Fatal("mismatch accepted")
	}
	c, err := s.SSHIdentityChange(ctx, id)
	if err != nil || c == nil {
		t.Fatalf("missing evidence: %v", err)
	}
	if err := s.TrustSSHIdentity(ctx, id, c.Token, "test"); err != nil {
		t.Fatal(err)
	}
	if err := cb("192.0.2.1:22", nil, next); err != nil {
		t.Fatal(err)
	}
	if err := cb("192.0.2.1:22", nil, old); err == nil {
		t.Fatal("old key accepted after replacement")
	}
}

func TestHostKeyStaleEndpointDiagnostic(t *testing.T) {
	ctx := context.Background()
	s, err := sqlite.Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	id, err := s.CreateDevice(ctx, domain.Device{Name: "fixture", Address: "192.0.2.1"})
	if err != nil {
		t.Fatal(err)
	}
	dev, _ := s.GetDevice(ctx, id)
	if err = s.SetDeviceAddress(ctx, id, "192.0.2.2", 22); err != nil {
		t.Fatal(err)
	}
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	key, _ := ssh.NewPublicKey(pub)
	var logs bytes.Buffer
	m := Manager{Store: s, Logger: slog.New(slog.NewJSONHandler(&logs, nil))}
	err = m.hostKeyCallback(ctx, dev)("192.0.2.1:22", nil, key)
	if !errors.Is(err, sqlite.ErrSSHDeviceChanged) || strings.Contains(err.Error(), "fingerprint") {
		t.Fatalf("wrong diagnostic: %v", err)
	}
	if logs.Len() != 0 {
		t.Fatal("failed stale dial reported trust")
	}
	if pin, _ := s.KnownHostKey(ctx, id); pin != "" {
		t.Fatal("stale dial pinned a key")
	}
}
