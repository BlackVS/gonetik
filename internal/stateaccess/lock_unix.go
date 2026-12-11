//go:build linux || darwin || freebsd || openbsd || netbsd || dragonfly

package stateaccess

import (
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

// openNoFollow keeps a lock file from being opened through a symbolic link.
const openNoFollow = unix.O_NOFOLLOW

func tryLock(f *os.File, exclusive bool) (bool, error) {
	mode := unix.LOCK_SH
	if exclusive {
		mode = unix.LOCK_EX
	}
	err := unix.Flock(int(f.Fd()), mode|unix.LOCK_NB)
	if errors.Is(err, unix.EWOULDBLOCK) || errors.Is(err, unix.EAGAIN) {
		return false, nil
	}
	return err == nil, err
}
