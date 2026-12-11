package stateaccess

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// RecoveryMarker is installed in a restored data directory before publication.
// Its presence is authoritative regardless of its contents or file type.
const RecoveryMarker = ".gonetik-recovery-pending"

var ErrRecoveryPending = errors.New("instance recovery is pending; inspect with instance recovery status before explicit activation")

// CheckRecoveryGate performs no writes. Callers that open state must also check
// under ownership so a cooperating exclusive operation cannot race admission.
func CheckRecoveryGate(dir string) error {
	info, err := os.Stat(dir)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("cannot inspect recovery data directory: %w", err)
	}
	if !info.IsDir() {
		return errors.New("recovery data path must be a directory")
	}
	_, err = os.Lstat(filepath.Join(dir, RecoveryMarker))
	if err == nil {
		return ErrRecoveryPending
	}
	if os.IsNotExist(err) {
		return nil
	}
	return fmt.Errorf("cannot inspect instance recovery gate: %w", err)
}
