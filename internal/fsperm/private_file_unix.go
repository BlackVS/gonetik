//go:build !windows

package fsperm

import "os"

func checkPrivateFile(_ *os.File, info os.FileInfo) error {
	if info.Mode().Perm()&0077 != 0 {
		return ErrPrivateFile
	}
	return nil
}
