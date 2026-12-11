package blob

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/BlackVS/gonetik/internal/secret"
	"github.com/BlackVS/gonetik/internal/stateaccess"
)

func rotationStores(t *testing.T) (*Store, *Store, string, []byte) {
	t.Helper()
	s, _, owner, id := ownedFixture(t)
	key := bytes.Repeat([]byte{0x91}, 32)
	box, err := secret.New(key)
	if err != nil {
		t.Fatal(err)
	}
	dst, err := NewOwned(s.dir, box, owner.BlobWork)
	if err != nil {
		t.Fatal(err)
	}
	plain := bytes.Repeat([]byte("synthetic rotation payload\x00"), 6000)
	if _, err := s.Put(id, bytes.NewReader(plain)); err != nil {
		t.Fatal(err)
	}
	return s, dst, id, plain
}

func TestBlobReencryptSharedAdmissionAndSamePath(t *testing.T) {
	s, dst, id, plain := rotationStores(t)
	if n, err := s.ReencryptTo(id, dst); err != nil || n != int64(len(plain)) {
		t.Fatalf("rotation: %d %v", n, err)
	}
	if err := s.Get(id, io.Discard); err == nil {
		t.Fatal("old key still decrypts")
	}
	var out bytes.Buffer
	if err := dst.Get(id, &out); err != nil || !bytes.Equal(out.Bytes(), plain) {
		t.Fatal("payload changed", err)
	}
	// A resumed already-migrated blob must authenticate and checkpoint again.
	called := false
	if _, err := dst.reencryptTo(id, dst, func(temp, final string) error {
		called = true
		return commitBlob(temp, final)
	}); err != nil || !called {
		t.Fatal("resume did not recommit", err)
	}
}

func TestBlobReencryptLateAuthenticationFailure(t *testing.T) {
	for _, truncate := range []bool{false, true} {
		t.Run(map[bool]string{false: "corrupt", true: "truncated"}[truncate], func(t *testing.T) {
			s, dst, id, _ := rotationStores(t)
			raw, err := os.ReadFile(s.path(id))
			if err != nil {
				t.Fatal(err)
			}
			if truncate {
				raw = raw[:len(raw)-1]
			} else {
				raw[len(raw)-1] ^= 1
			}
			if err := os.WriteFile(s.path(id), raw, 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := s.reencryptTo(id, dst, func(string, string) error { t.Fatal("published unauthenticated plaintext"); return nil }); !errors.Is(err, ErrReencryptSource) {
				t.Fatal("source failure misclassified", err)
			}
			after, err := os.ReadFile(s.path(id))
			if err != nil || !bytes.Equal(after, raw) {
				t.Fatal("source was replaced", err)
			}
			if _, err := os.Stat(s.path(id) + ".tmp"); !os.IsNotExist(err) {
				t.Fatal("temporary ciphertext retained", err)
			}
		})
	}
}

func TestBlobReencryptPublicationFailures(t *testing.T) {
	for _, afterRename := range []bool{false, true} {
		t.Run(map[bool]string{false: "before", true: "after"}[afterRename], func(t *testing.T) {
			s, dst, id, plain := rotationStores(t)
			failure := errors.New("checkpoint failed")
			_, err := s.reencryptTo(id, dst, func(temp, final string) error {
				if afterRename {
					if err := os.Rename(temp, final); err != nil {
						t.Fatal(err)
					}
				}
				return failure
			})
			if !errors.Is(err, failure) || errors.Is(err, ErrReencryptSource) {
				t.Fatal("destination failure misclassified", err)
			}
			reader := s
			if afterRename {
				reader = dst
			}
			var out bytes.Buffer
			if err := reader.Get(id, &out); err != nil || !bytes.Equal(out.Bytes(), plain) {
				t.Fatal("surviving ciphertext unreadable", err)
			}
			if _, err := reader.ReencryptTo(id, dst); err != nil {
				t.Fatal("resume failed", err)
			}
		})
	}
}

func TestBlobReencryptCancellationAndOutputFailure(t *testing.T) {
	s, dst, id, _ := rotationStores(t)
	raw, err := os.ReadFile(s.path(id))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	view := dst.WithContext(ctx)
	admit := view.admit
	view.admit = func(ctx context.Context) (*stateaccess.Guard, error) {
		g, err := admit(ctx)
		cancel()
		return g, err
	}
	if _, err := s.WithContext(ctx).ReencryptTo(id, view); !errors.Is(err, context.Canceled) {
		t.Fatal("cancel ignored", err)
	}
	// A destination that cannot create its temporary file must preserve the source.
	if err := os.Mkdir(s.path(id)+".tmp", 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(s.path(id)+".tmp", "keep"), []byte("sentinel"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ReencryptTo(id, dst); err == nil || errors.Is(err, ErrReencryptSource) {
		t.Fatal("output failure misclassified", err)
	}
	after, err := os.ReadFile(s.path(id))
	if err != nil || !bytes.Equal(after, raw) {
		t.Fatal("source changed", err)
	}
}

type failedClose struct{}

func (failedClose) Close() error { return errors.New("source close failed") }
func TestBlobReencryptSourceCloseFailure(t *testing.T) {
	s := newStore(t)
	r := &rotationReader{reader: bytes.NewReader([]byte("synthetic")), closer: failedClose{}}
	if _, err := s.put("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", r, func(string, string) error { t.Fatal("published after close failure"); return nil }); !errors.Is(err, ErrReencryptSource) {
		t.Fatal(err)
	}
}
