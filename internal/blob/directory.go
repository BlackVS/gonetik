package blob

import "path/filepath"

// PrepareDirectory durably creates an owner-controlled parent for a blob store.
// Callers can harden its inherited permissions before creating child stores.
// Existing paths are checkpointed too, covering interrupted provisioning.
func PrepareDirectory(dir string) error {
	if err := makeDurableDir(dir); err != nil {
		return err
	}
	if err := checkpointRemovalDirectory(dir); err != nil {
		return err
	}
	return checkpointRemovalDirectory(filepath.Dir(dir))
}
