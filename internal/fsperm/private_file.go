package fsperm

import (
	"errors"
	"os"
)

var ErrPrivateFile = errors.New("identity input must be a private regular file")

// CheckPrivateFile checks the opened file without changing its permissions.
func CheckPrivateFile(file *os.File) error {
	if file == nil {
		return ErrPrivateFile
	}
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return ErrPrivateFile
	}
	return checkPrivateFile(file, info)
}
