//go:build !linux

package recoveryexport

import (
	"errors"
	"os"
)

func instanceArchiveSpace(string, int64) error {
	return errors.New("whole-service archive production currently requires the Linux storage profile")
}

func instanceSingleLink(os.FileInfo) bool { return true }

func instanceFileIdentity(os.FileInfo) (string, uint64, error) {
	return "", 0, errors.New("capture inventory requires the Linux storage profile")
}
