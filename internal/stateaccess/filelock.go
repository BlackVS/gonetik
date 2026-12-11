package stateaccess

import (
	"context"
	"errors"
	"fmt"
	"os"
	"time"
)

// ErrLockBusy reports that another process held the lock for the whole wait.
var ErrLockBusy = errors.New("lock is held by another process")

// LockFile takes an exclusive advisory lock on path and creates the file when
// absent. It polls until ctx ends, so the caller chooses the wait; a context
// that is already done returns ErrLockBusy after one attempt. The file is never
// removed and never opened through a symbolic link. On Unix this is flock(2),
// so util-linux flock(1) on the same path cooperates with it.
func LockFile(ctx context.Context, path string) (*Guard, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|openNoFollow, 0600)
	if err != nil {
		return nil, fmt.Errorf("open lock file: %w", err)
	}
	for {
		ok, err := tryLock(f, true)
		if err != nil {
			f.Close()
			return nil, fmt.Errorf("lock file: %w", err)
		}
		if ok {
			return &Guard{file: f}, nil
		}
		timer := time.NewTimer(20 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			f.Close()
			return nil, ErrLockBusy
		case <-timer.C:
		}
	}
}
