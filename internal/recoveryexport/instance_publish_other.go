//go:build !linux

package recoveryexport

import "errors"

func sameInstallationFilesystem(string, string) error {
	return errors.New("installation publication requires Linux")
}
func publishInstallationDirectory(string, string) error {
	return errors.New("installation publication requires Linux")
}
