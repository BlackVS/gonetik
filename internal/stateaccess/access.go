// Package stateaccess coordinates cooperating processes using one local data directory.
package stateaccess

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"
)

const waitLimit = 5 * time.Second

type Guard struct {
	file *os.File
	once sync.Once
	err  error
}

// ExternalCopy serializes capture, transfer and reconciliation across processes.
// The instance-wide permanent lock also excludes concurrent work on each run.
func (o *Owner) ExternalCopy(ctx context.Context) (*Guard, error) {
	if o.closed.Load() {
		return nil, errors.New("state ownership is closed")
	}
	return acquire(ctx, filepath.Join(o.dir, ".gonetik-external-copy.lock"), true)
}

// TryExternalCopy keeps a waiting copy from occupying a queue worker while a
// different device's long transfer owns the instance-wide operation permit.
var ErrExternalCopyBusy = errors.New("external copy ownership is busy")

func (o *Owner) TryExternalCopy(ctx context.Context) (*Guard, error) {
	if o.closed.Load() {
		return nil, errors.New("state ownership is closed")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(o.dir, ".gonetik-external-copy.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	ok, err := tryLock(f, true)
	if err != nil {
		f.Close()
		return nil, err
	}
	if !ok {
		f.Close()
		return nil, ErrExternalCopyBusy
	}
	return &Guard{file: f}, nil
}

func (g *Guard) Close() error {
	if g == nil {
		return nil
	}
	g.once.Do(func() { g.err = g.file.Close() })
	return g.err
}

// Acquire never removes the lock file. Closing the descriptor (including process
// death) releases ownership without creating a second lock inode.
func acquire(ctx context.Context, path string, exclusive bool) (*Guard, error) {
	ctx, cancel := context.WithTimeout(ctx, waitLimit)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, fmt.Errorf("open coordination lock: %w", err)
	}
	for {
		if err := ctx.Err(); err != nil {
			f.Close()
			return nil, fmt.Errorf("state coordination busy: %w", err)
		}
		ok, err := tryLock(f, exclusive)
		if err != nil {
			f.Close()
			return nil, fmt.Errorf("lock local state: %w", err)
		}
		if ok {
			return &Guard{file: f}, nil
		}
		timer := time.NewTimer(20 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
		case <-timer.C:
		}
	}
}

type Owner struct {
	dir       string
	exclusive bool
	guard     *Guard
	closed    atomic.Bool
}

// Open takes ownership before callers open a database or load any key.
func Open(ctx context.Context, dir string, exclusive bool) (*Owner, error) {
	dir, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	dir, err = filepath.EvalSymlinks(dir)
	if err != nil {
		return nil, err
	}
	if err = CheckRecoveryGate(dir); err != nil {
		return nil, err
	}
	g, err := acquire(ctx, filepath.Join(dir, ".gonetik-state.lock"), exclusive)
	if err != nil {
		return nil, err
	}
	if err = CheckRecoveryGate(dir); err != nil {
		g.Close()
		return nil, err
	}
	if !exclusive {
		_, err = os.Lstat(filepath.Join(dir, "master.key.rotating"))
		if !os.IsNotExist(err) {
			g.Close()
			return nil, errors.New("unfinished or unreadable key rotation; stop all writers and resume key rotate")
		}
	}
	return &Owner{dir: dir, exclusive: exclusive, guard: g}, nil
}

func (o *Owner) Close() error    { o.closed.Store(true); return o.guard.Close() }
func (o *Owner) Exclusive() bool { return o != nil && !o.closed.Load() && o.exclusive }

// Artifacts uses a turnstile so an exclusive waiter prevents new readers from
// overtaking it once admitted. Every wait, including turnstile admission, is bounded.
func (o *Owner) Artifacts(ctx context.Context, exclusive bool) (*Guard, error) {
	if o.closed.Load() {
		return nil, errors.New("state ownership is closed")
	}
	ctx, cancel := context.WithTimeout(ctx, waitLimit)
	defer cancel()
	gate, err := acquire(ctx, filepath.Join(o.dir, ".gonetik-artifact-admission.lock"), true)
	if err != nil {
		return nil, err
	}
	defer gate.Close()
	return acquire(ctx, filepath.Join(o.dir, ".gonetik-artifacts.lock"), exclusive)
}

// Capture admits one workspace owner (or orphan cleaner) per instance. Keep it
// through assembly and cleanup. Its permanent lock file must never be removed.
func (o *Owner) Capture(ctx context.Context) (*Guard, error) {
	if o.closed.Load() {
		return nil, errors.New("state ownership is closed")
	}
	return acquire(ctx, filepath.Join(o.dir, ".gonetik-capture.lock"), true)
}

// Recovery serializes local preparation, commitment and cleanup. Keep the
// permanent lock file: removing it could admit two owners of different inodes.
func (o *Owner) Recovery(ctx context.Context) (*Guard, error) {
	if o.closed.Load() {
		return nil, errors.New("state ownership is closed")
	}
	return acquire(ctx, filepath.Join(o.dir, ".gonetik-recovery.lock"), true)
}

// BlobWork admits one memory-heavy blob operation per data directory. It is
// non-reentrant and independent of artifact ownership. Close the returned guard
// before acquiring other coordination or invoking a streamed caller callback;
// keep the Owner alive until all its work and guards have finished.
func (o *Owner) BlobWork(ctx context.Context) (*Guard, error) {
	if o.closed.Load() {
		return nil, errors.New("state ownership is closed")
	}
	ctx, cancel := context.WithTimeout(ctx, waitLimit)
	defer cancel()
	// A waiter keeps its turn while the current derivation finishes, so that
	// derivation cannot repeatedly reacquire the work permit ahead of it.
	gate, err := acquire(ctx, filepath.Join(o.dir, ".gonetik-blob-admission.lock"), true)
	if err != nil {
		return nil, err
	}
	defer gate.Close()
	return acquire(ctx, filepath.Join(o.dir, ".gonetik-blob-work.lock"), true)
}
