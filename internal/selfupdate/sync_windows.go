//go:build windows

package selfupdate

// Windows supports verifier tests, but not installation or the privileged
// updater. Linux is the supported deployment and durability boundary.
func syncDirectory(string) error { return nil }
