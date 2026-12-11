//go:build !windows

package blob

func checkpointRemovalDirectory(path string) error { return syncDirectory(path) }
