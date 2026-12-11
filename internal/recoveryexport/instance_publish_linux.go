//go:build linux

package recoveryexport

import (
	"errors"
	"golang.org/x/sys/unix"
	"os"
	"syscall"
)

func sameInstallationFilesystem(a, b string) error {
	x, e := os.Stat(a)
	if e != nil {
		return e
	}
	y, e := os.Stat(b)
	if e != nil {
		return e
	}
	if x.Sys().(*syscall.Stat_t).Dev != y.Sys().(*syscall.Stat_t).Dev {
		return errors.New("publication requires the same filesystem as the recovery operation")
	}
	return nil
}

func publishInstallationDirectory(source, target string) error {
	return unix.Renameat2(unix.AT_FDCWD, source, unix.AT_FDCWD, target, unix.RENAME_NOREPLACE)
}
