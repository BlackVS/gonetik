package selfupdate

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"
)

// Host implements the fixed installer profile, not arbitrary commands supplied
// over the web. The caller holds the host maintenance lock throughout Apply.
type Host interface {
	Preflight(context.Context, Candidate) error
	Current(context.Context) (Candidate, error)
	Stop(context.Context) error
	LockState(context.Context) (io.Closer, error)
	Backup(context.Context, string) error
	// A true flag proves replacement failed before attempting atomic rename.
	Replace(context.Context, Candidate) (beforeRename bool, err error)
	Start(context.Context) error
	Health(context.Context, Candidate) error
}

// StateTransitionHost applies confirmed state changes after the complete backup.
type StateTransitionHost interface {
	// A true flag certifies that the failed attempt left the state intact.
	TransitionState(context.Context, Candidate) (unchanged bool, err error)
}

type Operation struct {
	StateMutation    bool      `json:"state_mutation,omitempty"`
	ID               string    `json:"id"`
	Version          string    `json:"version"`
	Phase            string    `json:"phase"`
	BackupDir        string    `json:"backup_dir"`
	Error            string    `json:"error,omitempty"`
	Started          time.Time `json:"started"`
	Finished         time.Time `json:"finished,omitzero"`
	Previous         Candidate `json:"previous"`
	Candidate        Candidate `json:"candidate"`
	RecoveryPrevious bool      `json:"recovery_previous,omitempty"`
}

func ReadOperation(dir string) (Operation, error) {
	var operation Operation
	f, err := os.Open(filepath.Join(dir, "operation.json"))
	if err != nil {
		return operation, err
	}
	defer f.Close()
	decoder := json.NewDecoder(io.LimitReader(f, 16384))
	decoder.DisallowUnknownFields()
	err = decoder.Decode(&operation)
	return operation, err
}

func saveOperation(dir string, operation Operation) error {
	data, err := json.Marshal(operation)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, "operation-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, writeErr := f.Write(append(data, '\n'))
	if err = errors.Join(writeErr, f.Sync(), f.Close()); err != nil {
		return err
	}
	if err = os.Rename(f.Name(), filepath.Join(dir, "operation.json")); err != nil {
		return err
	}
	return syncDirectory(dir)
}

// Apply records each destructive boundary before crossing it. A failed upgrade
// never restores only the old executable over potentially migrated state.
func Apply(ctx context.Context, dir string, candidate Candidate, host Host) (operation Operation, result error) {
	previous, err := ReadOperation(dir)
	if err == nil && previous.Phase != "completed" && previous.Phase != "failed_before_replace" {
		return previous, errors.New("an interrupted upgrade requires administrator recovery before another attempt")
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return operation, fmt.Errorf("read upgrade operation: %w", err)
	}
	if err = host.Preflight(ctx, candidate); err != nil {
		return operation, err
	}
	previousBinary, err := host.Current(ctx)
	if err != nil {
		return operation, err
	}
	if err = os.MkdirAll(dir, 0700); err != nil {
		return operation, err
	}
	var nonce [16]byte
	if _, err = rand.Read(nonce[:]); err != nil {
		return operation, err
	}
	// Recovery needs only the selected binary identity, not release notes or
	// metadata for other platforms. Keep the durable journal small and bounded.
	identity := candidate
	identity.File = ""
	identity.Release.Notes = ""
	identity.Release.Artifacts = nil
	if identity.Transition != nil {
		transition := *identity.Transition
		transition.SuspendedSchedules = nil // The frozen digest binds the preview; recovery needs no display names.
		identity.Transition = &transition
	}
	operation = Operation{ID: hex.EncodeToString(nonce[:]), Version: candidate.Release.Version, Phase: "prepared", Started: time.Now().UTC(), Previous: previousBinary, Candidate: identity}
	operation.BackupDir = filepath.Join(dir, "rollback-"+operation.ID)
	if err = os.Mkdir(operation.BackupDir, 0700); err != nil {
		return operation, err
	}
	phase := func(value string) error { operation.Phase = value; return saveOperation(dir, operation) }
	if err = phase("prepared"); err != nil {
		return operation, err
	}
	var guard io.Closer
	stopRequested, replacementPossible := false, false
	conversionRefused := false
	defer func() {
		var releaseErr error
		if guard != nil {
			releaseErr = guard.Close()
			result = errors.Join(result, releaseErr)
		}
		if result == nil {
			return
		}
		// The caller's deadline may be the failure. Cleanup gets its own bounded
		// context so cancellation cannot prevent a necessary restart or stop.
		cleanup, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		if replacementPossible {
			result = errors.Join(result, host.Stop(cleanup))
			operation.Phase = "recovery_required"
		} else {
			operation.Phase = "failed_before_replace"
			if stopRequested {
				var restartErr error
				if conversionRefused && releaseErr != nil {
					restartErr = errors.New("could not release state ownership before restart")
				} else {
					restartErr = host.Start(cleanup)
				}
				if conversionRefused && restartErr == nil {
					restartErr = host.Health(cleanup, operation.Previous)
					if restartErr != nil {
						restartErr = errors.Join(restartErr, host.Stop(cleanup))
					}
				}
				if restartErr != nil {
					result = errors.Join(result, restartErr)
					operation.Phase = "recovery_required"
					operation.RecoveryPrevious = true
				}
			}
		}
		operation.Error = result.Error()
		operation.Finished = time.Now().UTC()
		result = errors.Join(result, saveOperation(dir, operation))
	}()
	if err = phase("stopping"); err != nil {
		return operation, err
	}
	stopRequested = true
	if err = host.Stop(ctx); err != nil {
		return operation, err
	}
	guard, err = host.LockState(ctx)
	if err != nil {
		return operation, err
	}
	if err = phase("capturing"); err != nil {
		return operation, err
	}
	if err = host.Backup(ctx, operation.BackupDir); err != nil {
		return operation, err
	}
	if err = phase("backup_verified"); err != nil {
		return operation, err
	}
	if candidate.Transition != nil && candidate.Transition.From != candidate.Transition.To {
		converter, ok := host.(StateTransitionHost)
		if !ok {
			return operation, errors.New("host cannot perform edition state conversion")
		}
		operation.StateMutation = true
		if err = phase("converting"); err != nil {
			return operation, err
		}
		replacementPossible = true
		unchanged, conversionErr := converter.TransitionState(ctx, candidate)
		if conversionErr != nil {
			if unchanged {
				// Return to the durable pre-conversion boundary before restarting.
				operation.StateMutation = false
				if err = phase("backup_verified"); err != nil {
					operation.StateMutation = true
					return operation, errors.Join(conversionErr, err)
				}
				replacementPossible = false
				conversionRefused = true
			}
			return operation, conversionErr
		}
	}
	if err = phase("replacing"); err != nil {
		return operation, err
	}
	replacementPossible = true
	beforeRename, err := host.Replace(ctx, candidate)
	if err != nil {
		// Leave the service stopped. Only explicit recovery may restart the
		// verified previous binary, and never over possibly converted state.
		operation.RecoveryPrevious = beforeRename && !operation.StateMutation
		return operation, err
	}
	if err = guard.Close(); err != nil {
		guard = nil
		return operation, err
	}
	guard = nil
	if err = phase("starting"); err != nil {
		return operation, err
	}
	if err = host.Start(ctx); err != nil {
		return operation, err
	}
	if err = phase("verifying"); err != nil {
		return operation, err
	}
	if err = host.Health(ctx, candidate); err != nil {
		return operation, err
	}
	operation.Finished = time.Now().UTC()
	if err = phase("completed"); err != nil {
		return operation, err
	}
	return operation, nil
}

// Recover resumes startup of the binary authorized at the recorded boundary.
// It never restores state or a different binary. The caller holds both the
// upgrade and maintenance locks and has obtained explicit operator confirmation.
func Recover(ctx context.Context, dir string, host Host) (operation Operation, result error) {
	operation, err := ReadOperation(dir)
	if err != nil {
		return operation, err
	}
	var expected Candidate
	terminal := "failed_before_replace"
	switch operation.Phase {
	case "prepared", "stopping", "capturing", "backup_verified", "failed_before_replace":
		expected = operation.Previous
	case "converting":
		return operation, errors.New("edition conversion was interrupted; restore the complete retained rollback before restarting")
	case "replacing", "starting", "verifying", "recovery_required":
		expected = operation.Candidate
		terminal = "completed"
		if operation.RecoveryPrevious {
			expected, terminal = operation.Previous, "failed_before_replace"
		}
	case "completed":
		return operation, errors.New("the recorded upgrade is already complete")
	default:
		return operation, errors.New("unknown upgrade phase; administrator inspection is required")
	}
	current, err := host.Current(ctx)
	if err != nil {
		return operation, err
	}
	match := func(candidate Candidate) bool {
		return candidate.Artifact.SHA256 != "" && candidate.Artifact.SHA256 == current.Artifact.SHA256 &&
			candidate.Artifact.Bytes == current.Artifact.Bytes && candidate.Release.Version == current.Release.Version
	}
	// A kill after recording replacement intent but before rename leaves the
	// original binary. No new process was started at this boundary.
	if operation.Phase == "replacing" && !operation.StateMutation && match(operation.Previous) {
		expected, terminal = operation.Previous, "failed_before_replace"
	}
	if operation.StateMutation && match(operation.Previous) {
		return operation, errors.New("edition state may have changed while the previous binary remains; restore the complete retained rollback")
	}
	if !match(expected) {
		return operation, errors.New("installed binary does not match the recorded recovery boundary; inspect the retained rollback copy")
	}
	if err = host.Stop(ctx); err != nil {
		return operation, err
	}
	guard, err := host.LockState(ctx)
	if err != nil {
		return operation, err
	}
	if err = guard.Close(); err != nil {
		return operation, err
	}
	if err = host.Start(ctx); err == nil {
		err = host.Health(ctx, expected)
	}
	if err != nil {
		cleanup, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		err = errors.Join(err, host.Stop(cleanup))
		operation.Error = err.Error()
		// Keep the original phase so another explicit recovery uses the same
		// expected binary, including an unchanged pre-replacement installation.
		return operation, errors.Join(err, saveOperation(dir, operation))
	}
	operation.Phase, operation.Error, operation.Finished = terminal, "", time.Now().UTC()
	return operation, saveOperation(dir, operation)
}
