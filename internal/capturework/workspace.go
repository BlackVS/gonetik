// Package capturework owns transient encrypted capture sources. It does not
// read SQLite, publish archives or select production budgets.
package capturework

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"

	"filippo.io/age"
	"github.com/BlackVS/gonetik/internal/fsperm"
	"github.com/BlackVS/gonetik/internal/stateaccess"
)

const rootName = ".gonetik-captures-v1"

// Limits charge ciphertext spool bytes and the full size of retained pins.
// OutputBytes is reserved, not written here: the archive writer must enforce
// that ceiling and own its output cleanup. These are logical payload budgets,
// not a filesystem quota or an estimate of allocation-unit overhead.
type Limits struct {
	SourceBytes, OutputBytes, InstanceBytes int64
	Entries                                 int
}

// Workspace is sequential: callers must stop all readers/writers before Close.
// It owns shared state and exclusive capture admission until cleanup finishes.
// Fields are private to avoid exposing the ephemeral private identity.
type Workspace struct {
	data, root, dir string
	owner           *stateaccess.Owner
	admission       *stateaccess.Guard
	identity        *age.X25519Identity
	limits          Limits
	used            int64
	entries         int
	closed          bool
	outputReserved  bool
}

func (w *Workspace) String() string { return "capture workspace {private}" }

// Open clears abandoned sources before admitting a new capture. A busy capture
// blocks both new work and cleanup; cancellation or the bounded lock wait ends
// the attempt without touching that workspace. All cooperating captures use
// the same permanent lock outside the removable workspace namespace.
func Open(ctx context.Context, data string, limits Limits) (_ *Workspace, err error) {
	if limits.SourceBytes <= 0 || limits.OutputBytes <= 0 || limits.InstanceBytes <= 0 || limits.Entries <= 0 || limits.OutputBytes > limits.InstanceBytes || limits.SourceBytes > limits.InstanceBytes-limits.OutputBytes {
		return nil, errors.New("invalid capture workspace budgets")
	}
	data, err = filepath.Abs(data)
	if err != nil || regularPath(data, true) != nil {
		return nil, errors.New("invalid capture data directory")
	}
	w := &Workspace{data: data, root: filepath.Join(data, rootName), limits: limits}
	w.owner, err = stateaccess.Open(ctx, data, false)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			_ = w.Close()
		}
	}()
	w.admission, err = w.owner.Capture(ctx)
	if err != nil {
		return nil, err
	}
	if err = os.Mkdir(w.root, 0700); err != nil && !os.IsExist(err) {
		return nil, err
	}
	if regularPath(w.root, true) != nil {
		return nil, errors.New("invalid capture workspace root")
	}
	if err = os.Chmod(w.root, 0700); err != nil {
		return nil, err
	}
	if err = fsperm.RestrictToOwner(w.root); err != nil {
		return nil, err
	}
	if err = cleanRoot(ctx, w.root); err != nil {
		return nil, err
	}
	if err = ctx.Err(); err != nil {
		return nil, err
	}
	id, err := randomID()
	if err != nil {
		return nil, err
	}
	w.dir = filepath.Join(w.root, "capture-"+id)
	if err = os.Mkdir(w.dir, 0700); err != nil {
		w.dir = ""
		return nil, err
	}
	w.identity, err = age.GenerateX25519Identity()
	if err != nil {
		return nil, err
	}
	return w, nil
}

// Artifacts must be held around the caller's read transaction and all Pin
// calls. Release it before archive assembly, but keep this Workspace open.
func (w *Workspace) Artifacts(ctx context.Context) (*stateaccess.Guard, error) {
	if w.closed {
		return nil, errors.New("capture workspace closed")
	}
	return w.owner.Artifacts(ctx, false)
}

func (w *Workspace) BlobWork(ctx context.Context) (*stateaccess.Guard, error) {
	if w.closed {
		return nil, errors.New("capture workspace closed")
	}
	return w.owner.BlobWork(ctx)
}

// ReserveOutput admits one encrypted archive attempt. The caller must enforce
// the returned ciphertext ceiling, stop writing before Close, and publish only
// by linking outside this disposable namespace. The extra slot is independent
// of the source entry limit. Failed attempts remain reserved until Close.
func (w *Workspace) ReserveOutput(ctx context.Context) (string, int64, error) {
	if w.closed || w.outputReserved {
		return "", 0, errors.New("capture output already reserved or workspace closed")
	}
	if err := ctx.Err(); err != nil {
		return "", 0, err
	}
	w.outputReserved = true
	return filepath.Join(w.dir, "archive.age"), w.limits.OutputBytes, nil
}

// Close unlinks only validated workspace entries, then releases admission and
// state even on cleanup failure. A later Open retries cleanup before admission.
// No published archive can live in this namespace. Never call concurrently.
func (w *Workspace) Close() error {
	if w.closed {
		return nil
	}
	w.closed = true
	w.identity = nil
	var err error
	if w.dir != "" {
		err = cleanDirectory(context.Background(), w.root, filepath.Base(w.dir))
	}
	if w.admission != nil {
		err = errors.Join(err, w.admission.Close())
	}
	if w.owner != nil {
		err = errors.Join(err, w.owner.Close())
	}
	return err
}

func (w *Workspace) admit(ctx context.Context) error {
	if w.closed {
		return errors.New("capture workspace closed")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if w.entries >= w.limits.Entries {
		return errors.New("capture entry limit exceeded")
	}
	w.entries++ // Failed operations remain charged until the capture is discarded.
	return nil
}

// WriteText encrypts a bounded input stream to a fresh spool. Only the public
// recipient is used for writes; the private identity never leaves memory.
// Any error invalidates the capture: callers must Close rather than publish it.
func (w *Workspace) WriteText(ctx context.Context, input io.Reader) (string, error) {
	if input == nil {
		return "", errors.New("capture input required")
	}
	if err := w.admit(ctx); err != nil {
		return "", err
	}
	id, err := randomID()
	if err != nil {
		return "", err
	}
	name := "text-" + id + ".age"
	f, err := os.OpenFile(filepath.Join(w.dir, name), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return "", err
	}
	defer f.Close()
	wc, err := age.Encrypt(&chargedWriter{ctx: ctx, w: w, out: f}, w.identity.Recipient())
	if err == nil {
		_, err = io.Copy(wc, contextReader{ctx, input})
		if closeErr := wc.Close(); err == nil {
			err = closeErr
		}
	}
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		err = ctx.Err()
	}
	if err != nil {
		return "", errors.New("capture text staging failed")
	}
	return name, nil
}

type chargedWriter struct {
	ctx context.Context
	w   *Workspace
	out io.Writer
}

func (c *chargedWriter) Write(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	if int64(len(p)) > c.w.limits.SourceBytes-c.w.used {
		return 0, errors.New("capture source budget exceeded")
	}
	n, err := c.out.Write(p)
	c.w.used += int64(n)
	if err == nil && n != len(p) {
		err = io.ErrShortWrite
	}
	return n, err
}

// Pin retains an existing encrypted blob by its validated ID. The caller must
// hold this workspace's shared artifact guard from snapshot selection through
// the last pin. Cooperating writers may replace names, never mutate inodes.
func (w *Workspace) Pin(ctx context.Context, id string) (string, error) {
	if !validID(id) {
		return "", errors.New("invalid capture blob ID")
	}
	if err := w.admit(ctx); err != nil {
		return "", err
	}
	source := filepath.Join(w.data, "blobs", id[:2], id+".age")
	if regularPath(source, false) != nil {
		return "", errors.New("invalid capture blob path")
	}
	info, err := os.Stat(source)
	if err != nil || info.Size() <= 0 || info.Size() > w.limits.SourceBytes-w.used {
		return "", errors.New("capture pin exceeds source budget")
	}
	name := "blob-" + id + ".age"
	if err := os.Link(source, filepath.Join(w.dir, name)); err != nil {
		return "", errors.New("cannot pin capture blob")
	}
	w.used += info.Size()
	return name, ctx.Err()
}

// ReadText lends one authenticated spool stream to visit. The caller must read
// through EOF to authenticate all bytes and apply its decoded/decompression
// limits. An error invalidates the whole archive, including earlier visits.
func (w *Workspace) ReadText(ctx context.Context, name string, visit func(io.Reader) error) error {
	if w.closed || !entryName(name, "text-") || visit == nil {
		return errors.New("invalid capture text read")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	path := filepath.Join(w.dir, name)
	if regularPath(path, false) != nil {
		return errors.New("invalid capture spool")
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	r, err := age.Decrypt(f, w.identity)
	if err == nil {
		err = visit(contextReader{ctx, r})
	}
	if err != nil {
		return errors.New("capture text read failed")
	}
	return ctx.Err()
}

// PinPath gives the prepared source its retained ciphertext location. It does
// not decrypt or validate payload metadata; that remains the source's duty.
func (w *Workspace) PinPath(name string) (string, error) {
	if w.closed || !entryName(name, "blob-") {
		return "", errors.New("invalid capture pin")
	}
	p := filepath.Join(w.dir, name)
	if err := regularPath(p, false); err != nil {
		return "", err
	}
	return p, nil
}

type contextReader struct {
	ctx context.Context
	in  io.Reader
}

func (r contextReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.in.Read(p)
}

func randomID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}
func validID(s string) bool {
	b, err := hex.DecodeString(s)
	return err == nil && len(b) == 16 && s == strings.ToLower(s)
}
func entryName(s, prefix string) bool {
	return strings.HasPrefix(s, prefix) && strings.HasSuffix(s, ".age") && validID(strings.TrimSuffix(strings.TrimPrefix(s, prefix), ".age"))
}

func regularPath(path string, directory bool) error {
	for first := true; ; first = false {
		i, err := os.Lstat(path)
		if err != nil {
			return err
		}
		if i.Mode()&os.ModeSymlink != 0 || (first && !directory && !i.Mode().IsRegular()) || ((!first || directory) && !i.IsDir()) {
			return errors.New("unexpected capture path type")
		}
		parent := filepath.Dir(path)
		if parent == path {
			return nil
		}
		path = parent
	}
}

func cleanRoot(ctx context.Context, root string) error {
	d, err := os.Open(root)
	if err != nil {
		return err
	}
	defer d.Close()
	for {
		entries, err := d.ReadDir(32)
		if err != nil && err != io.EOF {
			return err
		}
		for _, e := range entries {
			if err := cleanDirectory(ctx, root, e.Name()); err != nil {
				return err
			}
		}
		if err == io.EOF {
			return nil
		}
	}
}

func cleanDirectory(ctx context.Context, root, name string) error {
	if !strings.HasPrefix(name, "capture-") || !validID(strings.TrimPrefix(name, "capture-")) {
		return errors.New("unknown capture workspace")
	}
	dir := filepath.Join(root, name)
	if err := regularPath(dir, true); err != nil {
		return err
	}
	// Validate all entries before deleting anything. The caller holds exclusive
	// admission, so cooperating writers/cleaners cannot change this namespace.
	for _, remove := range []bool{false, true} {
		if err := scanDirectory(ctx, dir, remove); err != nil {
			return err
		}
	}
	return os.Remove(dir)
}

func scanDirectory(ctx context.Context, dir string, remove bool) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	for {
		entries, err := d.ReadDir(32)
		if err != nil && err != io.EOF {
			return err
		}
		for _, e := range entries {
			if err := ctx.Err(); err != nil {
				return err
			}
			p := filepath.Join(dir, e.Name())
			if (e.Name() != "archive.age" && !entryName(e.Name(), "text-") && !entryName(e.Name(), "blob-")) || regularPath(p, false) != nil {
				return errors.New("unknown capture workspace entry")
			}
			if remove {
				if err := os.Remove(p); err != nil {
					return err
				}
			}
		}
		if err == io.EOF {
			return nil
		}
	}
}
