package blob

import (
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
)

// Windows has no ordinary directory fsync. Publish newly created directories
// using the same write-through move contract as the encrypted file. Existing
// ancestors must have been durably provisioned by their owner.
func makeDurableDir(path string) error {
	path, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	if info, err := os.Stat(path); err == nil {
		if !info.IsDir() {
			return &os.PathError{Op: "mkdir", Path: path, Err: windows.ERROR_DIRECTORY}
		}
		return nil
	} else if !os.IsNotExist(err) {
		return err
	}
	parent := filepath.Dir(path)
	if parent == path {
		return &os.PathError{Op: "mkdir", Path: path, Err: windows.ERROR_PATH_NOT_FOUND}
	}
	if err := makeDurableDir(parent); err != nil {
		return err
	}
	temp, err := os.MkdirTemp(parent, ".gonetik-dir-")
	if err != nil {
		return err
	}
	defer os.Remove(temp) // Only this attempt's empty temporary directory.
	return moveThrough(temp, path, false)
}

func commitBlob(temp, destination string) error {
	return moveThrough(temp, destination, true)
}

func moveThrough(from, to string, replace bool) error {
	from, err := filepath.Abs(from)
	if err != nil {
		return err
	}
	to, err = filepath.Abs(to)
	if err != nil {
		return err
	}
	src, err := windows.UTF16PtrFromString(longPath(from))
	if err != nil {
		return err
	}
	dst, err := windows.UTF16PtrFromString(longPath(to))
	if err != nil {
		return err
	}
	flags := uint32(windows.MOVEFILE_WRITE_THROUGH)
	if replace {
		flags |= windows.MOVEFILE_REPLACE_EXISTING
	}
	return windows.MoveFileEx(src, dst, flags)
}

func longPath(path string) string {
	if strings.HasPrefix(path, `\\?\`) {
		return path
	}
	if strings.HasPrefix(path, `\\`) {
		return `\\?\UNC\` + path[2:]
	}
	return `\\?\` + path
}
