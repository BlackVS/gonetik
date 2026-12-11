package blob

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBlobDiscardDurableCheckpointAndRetry(t *testing.T) {
	s := newStore(t)
	id := strings.Repeat("a", 32)
	p := s.path(id)
	if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{p, p + ".tmp", p + ".other"} {
		if err := os.WriteFile(path, []byte("synthetic"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	failure := errors.New("checkpoint failed")
	calls := 0
	checkpoint := func(dir string) error {
		calls++
		if dir != filepath.Dir(p) {
			t.Fatal("wrong directory", dir)
		}
		for _, path := range []string{p, p + ".tmp"} {
			if _, err := os.Stat(path); !os.IsNotExist(err) {
				t.Fatal("checkpoint before removal", err)
			}
		}
		return failure
	}
	for range 2 {
		if err := s.discardReservedDurably(id, checkpoint); !errors.Is(err, failure) {
			t.Fatal("checkpoint failure lost", err)
		}
	}
	if calls != 2 {
		t.Fatal("absent retry skipped checkpoint")
	}
	if err := s.DiscardReservedDurably(id); err != nil {
		t.Fatal("native checkpoint", err)
	}
	if _, err := os.Stat(p + ".other"); err != nil {
		t.Fatal("unrelated file removed", err)
	}
}

func TestBlobDiscardDurableMissingShardAndRefusals(t *testing.T) {
	s := newStore(t)
	id := strings.Repeat("b", 32)
	called := false
	if err := s.discardReservedDurably(id, func(dir string) error {
		called = true
		if dir != s.dir {
			t.Fatal(dir)
		}
		return nil
	}); err != nil || !called {
		t.Fatal("missing shard skipped root checkpoint", err)
	}
	if err := s.DiscardReservedDurably(id); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"", strings.ToUpper(id), "../" + id, strings.Repeat("z", 32)} {
		if err := s.discardReservedDurably(bad, func(string) error { t.Fatal("invalid ID checkpointed"); return nil }); err == nil {
			t.Fatal("invalid ID accepted")
		}
	}
	p := s.path(id)
	if err := os.MkdirAll(p+".tmp", 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte("preserve"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := s.DiscardReservedDurably(id); err == nil {
		t.Fatal("nonregular temporary path accepted")
	}
	if _, err := os.Stat(p); err != nil {
		t.Fatal("continued after refusal", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := s.WithContext(ctx).DiscardReservedDurably(id); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

func TestBlobDiscardDurableRejectsShardLink(t *testing.T) {
	s := newStore(t)
	outside := t.TempDir()
	id := strings.Repeat("c", 32)
	if err := os.WriteFile(filepath.Join(outside, id+".age"), []byte("unowned"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(s.dir, "cc")); err != nil {
		t.Skip("symlink privilege unavailable", err)
	}
	if err := s.DiscardReservedDurably(id); err == nil {
		t.Fatal("shard link followed")
	}
	if _, err := os.Stat(filepath.Join(outside, id+".age")); err != nil {
		t.Fatal("unowned file removed", err)
	}
}
