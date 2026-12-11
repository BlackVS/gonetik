package blob

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/BlackVS/gonetik/internal/secret"
	"github.com/BlackVS/gonetik/internal/stateaccess"
)

func ownedFixture(t *testing.T) (*Store, *Reader, *stateaccess.Owner, string) {
	t.Helper()
	dir := t.TempDir()
	owner, err := stateaccess.Open(context.Background(), dir, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { owner.Close() })
	box, err := secret.LoadOrCreate(filepath.Join(dir, "master.key"))
	if err != nil {
		t.Fatal(err)
	}
	s, err := NewOwned(filepath.Join(dir, "blobs"), box, owner.BlobWork)
	if err != nil {
		t.Fatal(err)
	}
	reader, err := OpenReadOnlyOwned(s.dir, box, owner.BlobWork)
	if err != nil {
		t.Fatal(err)
	}
	id := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	if _, err = s.Put(id, bytes.NewBufferString("original")); err != nil {
		t.Fatal(err)
	}
	return s, reader, owner, id
}

func TestOwnedBlobCancellationAndRelease(t *testing.T) {
	s, r, o, id := ownedFixture(t)
	peer, err := stateaccess.Open(context.Background(), filepath.Dir(s.dir), false)
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	ciphertext, err := os.ReadFile(s.path(id))
	if err != nil {
		t.Fatal(err)
	}
	for name, run := range map[string]func(context.Context) error{
		"put": func(ctx context.Context) error {
			_, err := s.WithContext(ctx).Put("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", bytes.NewBufferString("new"))
			return err
		},
		"get": func(ctx context.Context) error { return s.WithContext(ctx).Get(id, io.Discard) },
		"decrypt": func(ctx context.Context) error {
			return r.WithContext(ctx).Decrypt(bytes.NewReader(ciphertext), io.Discard)
		},
	} {
		t.Run(name, func(t *testing.T) {
			g, err := peer.BlobWork(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
			err = run(ctx)
			cancel()
			g.Close()
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("admission bypassed or context lost: %v", err)
			}
		})
	}
	if _, err := os.Stat(s.path("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb") + ".tmp"); !os.IsNotExist(err) {
		t.Fatalf("failed put left temp file: %v", err)
	}
	// Invalid ciphertext must release admission without poisoning the next operation.
	if err := r.Decrypt(bytes.NewBufferString("invalid"), io.Discard); err == nil {
		t.Fatal("invalid ciphertext accepted")
	}
	g, err := peer.BlobWork(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	g.Close()
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if err := s.WithContext(cancelled).Get(id, io.Discard); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if err := s.Get(id, io.Discard); err != nil {
		t.Fatal("operation context mutated original store", err)
	}
	o.Close()
	if err := s.Get(id, io.Discard); err == nil {
		t.Fatal("closed owner bypassed")
	}
}

type callbackReader struct {
	call   func() error
	source io.Reader
}

func (r *callbackReader) Read(p []byte) (int, error) {
	if r.call != nil {
		call := r.call
		r.call = nil
		if err := call(); err != nil {
			return 0, err
		}
	}
	return r.source.Read(p)
}

type callbackWriter struct {
	call func() error
	bytes.Buffer
}

func (w *callbackWriter) Write(p []byte) (int, error) {
	if w.call != nil {
		call := w.call
		w.call = nil
		if err := call(); err != nil {
			return 0, err
		}
	}
	return w.Buffer.Write(p)
}

func TestOwnedBlobStreamingDoesNotHoldAdmission(t *testing.T) {
	s, _, _, id := ownedFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	active := s.WithContext(ctx)
	input := &callbackReader{call: func() error { return active.Get(id, io.Discard) }, source: bytes.NewBufferString("nested")}
	second := "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	if _, err := active.Put(second, input); err != nil {
		t.Fatal("put retained permit into payload callback", err)
	}
	output := &callbackWriter{call: func() error {
		_, err := active.Put("cccccccccccccccccccccccccccccccc", bytes.NewBufferString("callback"))
		return err
	}}
	if err := active.Get(second, output); err != nil {
		t.Fatal("get retained permit into payload callback", err)
	}
	if output.String() != "nested" {
		t.Fatal("payload changed")
	}
}

func TestOwnedBlobCancelledPayloadIsNotPublished(t *testing.T) {
	s, _, _, _ := ownedFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	input := &callbackReader{call: func() error { cancel(); return nil }, source: bytes.NewBufferString("cancel during stream")}
	id := "dddddddddddddddddddddddddddddddd"
	if _, err := s.WithContext(ctx).Put(id, input); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	for _, p := range []string{s.path(id), s.path(id) + ".tmp"} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Fatalf("cancelled output exists: %s", p)
		}
	}
}

func TestOfflineReaderCreatesNoCoordinationFiles(t *testing.T) {
	dir := t.TempDir()
	box, err := secret.LoadOrCreate(filepath.Join(dir, "master.key"))
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(filepath.Join(dir, "blobs"), box)
	if err != nil {
		t.Fatal(err)
	}
	id := "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"
	if _, err := s.Put(id, bytes.NewBufferString("offline")); err != nil {
		t.Fatal(err)
	}
	r, err := OpenReadOnly(s.dir, box)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Get(id, io.Discard); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(s.dir), ".gonetik-blob-work.lock")); !os.IsNotExist(err) {
		t.Fatal("offline reader created a lock", err)
	}
}
