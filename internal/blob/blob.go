// Package blob is an encrypted on-disk store for large secrets — binary
// router backups. Each blob is age-encrypted to a scrypt recipient derived
// from the secret box's master key, so the store is unreadable without it.
// Blobs are sharded by the first byte of their id to keep directories small.
//
// The 0600/0700 file modes used here are owner-only on POSIX. On Windows
// they aren't meaningfully enforced on their own, but this store's directory
// is always a subdirectory of data_dir (see config.Config.BlobDir), which
// cmd/gonetik's open() hardens with a real, inheritable ACL on Windows via
// internal/fsperm — new shards and blob files created under it inherit that
// restriction automatically.
package blob

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"filippo.io/age"

	"github.com/BlackVS/gonetik/internal/secret"
	"github.com/BlackVS/gonetik/internal/stateaccess"
)

// The scrypt work factor is the base-two logarithm of the key derivation's cost.
// Stretching protects a guessable password. The passphrase here is 256 bits
// derived from the master key, which no work factor makes easier or harder to
// find, and whoever holds the master key derives it directly. age's default of
// 18 therefore bought no secrecy and cost every read and write of a blob about
// 0.4 s and 256 MiB.
const (
	// WriteWorkFactor is used for every blob written now.
	WriteWorkFactor = 10
	// MaxWorkFactor is the most a reader accepts: the factor of blobs written
	// before WriteWorkFactor was introduced. Those stay readable at their old
	// cost until they are rewritten, which key rotation does for every blob.
	MaxWorkFactor = 18
)

// Store writes and reads age-encrypted blobs under a directory.
type Store struct {
	dir   string
	rcpt  *age.ScryptRecipient
	idnt  *age.ScryptIdentity
	ctx   context.Context
	admit Admission
}

// Admission must belong to the original data-directory owner, which outlives
// the store and every operation. It is acquired only around key derivation.
type Admission func(context.Context) (*stateaccess.Guard, error)

func NewOwned(dir string, box *secret.Box, admit Admission) (*Store, error) {
	if admit == nil {
		return nil, errors.New("blob work admission required")
	}
	s, err := New(dir, box)
	if err != nil {
		return nil, err
	}
	s.admit = admit
	return s, nil
}

// WithContext returns an operation-local view without mutating the shared store.
func (s *Store) WithContext(ctx context.Context) *Store {
	copy := *s
	copy.ctx = ctx
	return &copy
}

// New opens an offline/test store without work admission. Live callers use
// NewOwned. The passphrase is derived from the master key.
func New(dir string, box *secret.Box) (*Store, error) {
	if err := makeDurableDir(dir); err != nil {
		return nil, err
	}
	return storeFromBox(dir, box)
}

// Reader exposes only decryption. OpenReadOnly performs no writes; its owned
// counterpart can create coordination locks. Cold-copy callers validate paths.
type Reader struct{ store *Store }

func OpenReadOnly(dir string, box *secret.Box) (*Reader, error) {
	s, err := storeFromBox(dir, box)
	if err != nil {
		return nil, err
	}
	return &Reader{store: s}, nil
}

func OpenReadOnlyOwned(dir string, box *secret.Box, admit Admission) (*Reader, error) {
	if admit == nil {
		return nil, errors.New("blob work admission required")
	}
	r, err := OpenReadOnly(dir, box)
	if err != nil {
		return nil, err
	}
	r.store.admit = admit
	return r, nil
}

func (r *Reader) WithContext(ctx context.Context) *Reader {
	return &Reader{store: r.store.WithContext(ctx)}
}

func (r *Reader) Get(id string, w io.Writer) error { return r.store.Get(id, w) }

// Decrypt reads retained ciphertext supplied by a trusted caller. It uses the
// same bounded scrypt identity as Get without depending on an original path.
func (r *Reader) Decrypt(input io.Reader, output io.Writer) error {
	decoded, err := r.store.decrypt(input)
	if err != nil {
		return err
	}
	_, err = io.Copy(contextWriter{r.store.ctx, output}, decoded)
	return errors.Join(err, r.store.ctx.Err())
}

func storeFromBox(dir string, box *secret.Box) (*Store, error) {
	// A stable, high-entropy passphrase DETERMINISTICALLY derived from the
	// master key — it must be identical across process restarts, or blobs
	// written by one run cannot be read by the next. (box.Seal is randomized
	// and would break that; DeriveHex is a fixed HKDF.) age's scrypt KDF then
	// stretches it per blob.
	pass, err := box.DeriveHex("blob-store-passphrase-v1", 32)
	if err != nil {
		return nil, err
	}
	rcpt, err := age.NewScryptRecipient(pass)
	if err != nil {
		return nil, err
	}
	rcpt.SetWorkFactor(WriteWorkFactor)
	idnt, err := age.NewScryptIdentity(pass)
	if err != nil {
		return nil, err
	}
	// Bound corrupted stored headers for publication readback as well as
	// explicit read-only readers.
	idnt.SetMaxWorkFactor(MaxWorkFactor)
	return &Store{dir: dir, rcpt: rcpt, idnt: idnt, ctx: context.Background()}, nil
}

func (s *Store) work() (*stateaccess.Guard, error) {
	if err := s.ctx.Err(); err != nil {
		return nil, err
	}
	if s.admit == nil {
		// Explicit offline/test store.
		return nil, nil
	}
	return s.admit(s.ctx)
}

func (s *Store) encrypt(w io.Writer) (enc io.WriteCloser, err error) {
	g, err := s.work()
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, g.Close(), s.ctx.Err()) }()
	return age.Encrypt(w, s.rcpt)
}

func (s *Store) decrypt(r io.Reader) (dec io.Reader, err error) {
	g, err := s.work()
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, g.Close(), s.ctx.Err()) }()
	return age.Decrypt(r, s.idnt)
}

type contextReader struct {
	ctx context.Context
	io.Reader
}

func (r contextReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.Reader.Read(p)
}

type contextWriter struct {
	ctx context.Context
	io.Writer
}

func (w contextWriter) Write(p []byte) (int, error) {
	if err := w.ctx.Err(); err != nil {
		return 0, err
	}
	return w.Writer.Write(p)
}

// DiscardReserved removes only a reserved ID's final and temporary regular
// files. Callers must fence publication and stop writers before calling it.
// Successful removal is not a durable tombstone: retain the reservation so an
// offline sweep can repeat deletion after a crash. It never sweeps by prefix.
func (s *Store) DiscardReserved(id string) error {
	if len(id) != 32 || strings.ToLower(id) != id {
		return fmt.Errorf("invalid reserved blob ID")
	}
	if _, err := hex.DecodeString(id); err != nil {
		return fmt.Errorf("invalid reserved blob ID")
	}
	for _, path := range []string{s.path(id) + ".tmp", s.path(id)} {
		info, err := os.Lstat(path)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("reserved blob path is not a regular file")
		}
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	return nil
}

// NewID returns a fresh random blob id (hex).
func NewID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func (s *Store) path(id string) string {
	shard := "00"
	if len(id) >= 2 {
		shard = id[:2]
	}
	return filepath.Join(s.dir, shard, id+".age")
}

// Put encrypts r into a blob and returns bytes written (plaintext size). The
// write is atomic: a temp file in the same shard directory is synced and then
// renamed into place and its namespace committed. A crash mid-write never
// truncates an existing blob. Master-key rotation rewrites each blob under its
// same id; a commit error can leave the new ciphertext visible, so the caller
// must retain both keys until it has reconciled the interrupted rotation.
func (s *Store) Put(id string, r io.Reader) (int64, error) {
	return s.put(id, r, commitBlob)
}

func (s *Store) put(id string, r io.Reader, commit func(string, string) error) (int64, error) {
	return s.putBounded(id, r, commit, nil)
}

// PutBounded enforces a ciphertext byte ceiling, including the age header and
// final authentication chunk. Written bytes include a failed temporary write.
func (s *Store) PutBounded(id string, r io.Reader, limit int64) (int64, int64, error) {
	if limit <= 0 {
		return 0, 0, ErrCiphertextBudget
	}
	budget := &ciphertextBudget{remaining: limit}
	n, err := s.putBounded(id, r, commitBlob, budget)
	return n, limit - budget.remaining, err
}

var ErrCiphertextBudget = errors.New("encrypted storage byte budget exceeded")

type ciphertextBudget struct {
	remaining int64
	target    io.Writer
}

func (b *ciphertextBudget) Write(p []byte) (int, error) {
	if int64(len(p)) > b.remaining {
		return 0, ErrCiphertextBudget
	}
	n, err := b.target.Write(p)
	b.remaining -= int64(n)
	return n, err
}

func (s *Store) putBounded(id string, r io.Reader, commit func(string, string) error, budget *ciphertextBudget) (int64, error) {
	if err := s.ctx.Err(); err != nil {
		return 0, err
	}
	p := s.path(id)
	if err := makeDurableDir(filepath.Dir(p)); err != nil {
		return 0, err
	}
	tmp := p + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return 0, err
	}
	n, err := func() (int64, error) {
		var output io.Writer = f
		if budget != nil {
			budget.target = f
			output = budget
		}
		w, err := s.encrypt(output)
		if err != nil {
			return 0, err
		}
		n, err := io.Copy(w, contextReader{s.ctx, r})
		if err != nil {
			w.Close()
			return 0, err
		}
		if err := w.Close(); err != nil {
			return 0, err
		}
		return n, f.Sync()
	}()
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = s.ctx.Err()
	}
	if err == nil {
		err = commit(tmp, p)
	}
	if err != nil {
		os.Remove(tmp)
		return 0, err
	}
	return n, nil
}

// Get decrypts a blob to w.
func (s *Store) Get(id string, w io.Writer) error {
	f, err := os.Open(s.path(id))
	if err != nil {
		return err
	}
	defer f.Close()
	r, err := s.decrypt(f)
	if err != nil {
		return fmt.Errorf("decrypt blob %s: %w", id, err)
	}
	_, err = io.Copy(contextWriter{s.ctx, w}, r)
	return errors.Join(err, s.ctx.Err())
}

// Delete removes a blob (no error if already gone).
func (s *Store) Delete(id string) error {
	// Writers must be fenced before cleanup, including a partial atomic write.
	for _, path := range []string{s.path(id), s.path(id) + ".tmp"} {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	return nil
}

// List returns every blob id currently in the store (walking the sharded
// directory structure), for master-key rotation to re-encrypt each one.
func (s *Store) List() ([]string, error) {
	var ids []string
	err := filepath.WalkDir(s.dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || filepath.Ext(path) != ".age" {
			return nil
		}
		ids = append(ids, strings.TrimSuffix(filepath.Base(path), ".age"))
		return nil
	})
	if err != nil {
		return nil, err
	}
	return ids, nil
}
