package fsperm

import (
	"errors"
	"os"
	"path/filepath"
)

// ProbeHardLinks checks the output filesystem with empty, owned temporary files
// before a long transfer or export. Existing caller files are never replaced.
func ProbeHardLinks(parent string) error {
	work, err := os.MkdirTemp(parent, ".gonetik-link-probe-")
	if err != nil {
		return errors.New("cannot create output capability probe")
	}
	defer os.Remove(work)
	source, target := filepath.Join(work, "source"), filepath.Join(work, "target")
	f, err := os.OpenFile(source, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return errors.New("cannot create output capability probe")
	}
	defer os.Remove(source)
	if f.Close() != nil {
		return errors.New("cannot close output capability probe")
	}
	if os.Link(source, target) != nil {
		return errors.New("output filesystem must support hard links; choose another destination")
	}
	if os.Remove(target) != nil {
		return errors.New("cannot remove output capability probe")
	}
	return nil
}
