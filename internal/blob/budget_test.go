package blob

import (
	"bytes"
	"errors"
	"io"
	"os"
	"syscall"
	"testing"

	"github.com/BlackVS/gonetik/internal/secret"
)

func TestBlobCiphertextBudget(t *testing.T) {
	box, err := secret.New(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	b, err := New(t.TempDir(), box)
	if err != nil {
		t.Fatal(err)
	}
	id, err := NewID()
	if err != nil {
		t.Fatal(err)
	}
	payload := bytes.Repeat([]byte{7}, 70000)
	_, written, err := b.PutBounded(id, bytes.NewReader(payload), int64(len(payload)))
	if !errors.Is(err, ErrCiphertextBudget) || written > int64(len(payload)) {
		t.Fatal("ciphertext overhead was not bounded", written, err)
	}
	if _, err := os.Stat(b.path(id)); !os.IsNotExist(err) {
		t.Fatal("failed budget published a file")
	}
	n, written, err := b.PutBounded(id, bytes.NewReader(payload), int64(len(payload)+4096))
	if err != nil || n != int64(len(payload)) || written <= n {
		t.Fatal(n, written, err)
	}
	info, err := os.Stat(b.path(id))
	if err != nil || info.Size() != written {
		t.Fatal("ciphertext accounting", err)
	}
	if err := b.Get(id, io.Discard); err != nil {
		t.Fatal(err)
	}
	other, _ := NewID()
	budget := &ciphertextBudget{remaining: 100000}
	_, err = b.putBounded(other, bytes.NewReader(payload), func(string, string) error { return syscall.ENOSPC }, budget)
	if !errors.Is(err, syscall.ENOSPC) {
		t.Fatal("write failure lost", err)
	}
	if _, err := os.Stat(b.path(other)); !os.IsNotExist(err) {
		t.Fatal("failed publication appeared")
	}
}
