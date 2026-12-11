//go:build linux

package recoveryexport

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

func instanceArchiveSpace(dir string, maximum int64) error {
	var s syscall.Statfs_t
	if err := syscall.Statfs(dir, &s); err != nil || s.Bsize <= 0 {
		return errors.New("cannot measure whole-service publication space")
	}
	needed := uint64(maximum + 1<<30)
	blocks := (needed + uint64(s.Bsize) - 1) / uint64(s.Bsize)
	if s.Bavail < blocks {
		return errors.New("whole-service publication requires output capacity and a 1 GiB reserve")
	}
	return nil
}

func instanceSingleLink(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && stat.Nlink == 1
}

func instanceFileIdentity(info os.FileInfo) (string, uint64, error) {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return "", 0, errors.New("cannot identify capture filesystem object")
	}
	return fmt.Sprintf("%x:%x", stat.Dev, stat.Ino), uint64(stat.Nlink), nil
}
