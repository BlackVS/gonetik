//go:build !windows

package blob

import (
	"os"
	"path/filepath"
)

// Sync even existing directories: a previous interrupted attempt may have
// created them without completing the parent-directory checkpoint.
func makeDurableDir(path string) error {
	path, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	if err = os.MkdirAll(path, 0o700); err != nil {
		return err
	}
	for {
		if err = syncDirectory(path); err != nil {
			return err
		}
		parent := filepath.Dir(path)
		if parent == path {
			return nil
		}
		path = parent
	}
}

func syncDirectory(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	err = f.Sync()
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	return err
}

func commitBlob(temp, destination string) error {
	return commitBlobWithSync(temp, destination, syncDirectory)
}

func commitBlobWithSync(temp, destination string, sync func(string) error) error {
	if err := os.Rename(temp, destination); err != nil {
		return err
	}
	// An error here means the new ciphertext can already be visible. Never
	// delete the destination or claim a successful durable commit on that error.
	return sync(filepath.Dir(destination))
}
