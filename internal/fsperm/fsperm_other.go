//go:build !windows

package fsperm

// On POSIX, os.MkdirAll(dir, 0o700) already restricts the directory to its
// owner; there is nothing more to do here.
func restrictToOwner(dir string) error { return nil }
