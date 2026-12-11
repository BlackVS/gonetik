// Package instancebackup coordinates an unattended whole-service backup on the
// host: it pauses the service, captures its stopped state, restarts it, and only
// then encrypts, uploads and verifies the archive. Every step is written to a
// durable state file first, so an interrupted run is finished by the next one.
package instancebackup

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"time"
)

// Phases of a run, in order. A failed run keeps the phase it failed in.
const (
	PhasePreflight  = "preflight"
	PhaseStopping   = "stopping"
	PhaseCapturing  = "capturing"
	PhaseRestarting = "restarting"
	PhaseSealing    = "sealing"
	PhaseUploading  = "uploading"
	PhaseCleaning   = "cleaning"
	PhaseDone       = "done"
	// PhaseRecovery is the failure phase of an unfinished run that this
	// invocation could not take over. It is never a run's own phase.
	PhaseRecovery = "recovery"
)

const (
	stateName   = "state.json"
	lockName    = ".gonetik-instance-backup.lock"
	stateFormat = "gonetik-instance-backup"
	stateLimit  = 1 << 20
	// Version 2 added the alert record. Version 1 files are read and rewritten.
	stateVersion = 2
)

// Failure names the phase a run stopped in, why, and what the operator does next.
type Failure struct {
	Phase   string `json:"phase"`
	Message string `json:"message"`
	Action  string `json:"action"`
}

// Limits are the bounds a run was started with, in seconds.
type Limits struct {
	Stop    float64 `json:"stop_timeout_seconds"`
	Capture float64 `json:"capture_deadline_seconds"`
	Start   float64 `json:"start_timeout_seconds"`
	Seal    float64 `json:"seal_deadline_seconds"`
	Upload  float64 `json:"upload_deadline_seconds"`
}

type Archive struct {
	SHA256 string `json:"sha256"`
	Bytes  int64  `json:"bytes"`
}

type Remote struct {
	Key         string    `json:"key"`
	Versions    []string  `json:"versions"`
	RetainUntil time.Time `json:"retain_until"`
	VerifiedAt  time.Time `json:"verified_at"`
}

// Attempt is one run of the coordinator. StopRequested is written before the service is asked to
// stop, so a crash at any later point still leads to a restart.
type Attempt struct {
	ID               string    `json:"id"`
	Operation        string    `json:"operation"`
	Unit             string    `json:"unit"`
	Phase            string    `json:"phase"`
	StartedAt        time.Time `json:"started_at"`
	FinishedAt       time.Time `json:"finished_at,omitzero"`
	Limits           Limits    `json:"limits"`
	ServiceWasActive bool      `json:"service_was_active"`
	StopRequested    bool      `json:"stop_requested"`
	Restarted        bool      `json:"restarted"`
	PauseStartedAt   time.Time `json:"pause_started_at,omitzero"`
	PauseEndedAt     time.Time `json:"pause_ended_at,omitzero"`
	PauseSeconds     float64   `json:"pause_seconds,omitempty"`
	SnapshotID       string    `json:"snapshot_id,omitempty"`
	Archive          *Archive  `json:"archive,omitempty"`
	Remote           *Remote   `json:"remote,omitempty"`
	// Aborted is the reason no usable capture exists. It is kept apart from
	// Failure so a later restart failure does not hide it.
	Aborted *Failure `json:"aborted,omitempty"`
	Failure *Failure `json:"failure,omitempty"`
}

// Alert conditions. ok is the absence of a problem.
const (
	AlertOK          = "ok"
	AlertFailed      = "failed"
	AlertOverdue     = "overdue"
	AlertServiceDown = "service_down"
)

// Alert is what the operator has been and still has to be told. Condition is
// the current state of the backup. Every change of condition adds one notice to
// Pending; a notice leaves the list only when every channel has it, so one that
// could not be delivered is not lost. Notified is the last condition every
// channel was told.
type Alert struct {
	Condition  string          `json:"condition"`
	Phase      string          `json:"phase,omitempty"`
	Since      time.Time       `json:"since,omitzero"`
	Notified   string          `json:"notified"`
	NotifiedAt time.Time       `json:"notified_at,omitzero"`
	Error      string          `json:"error,omitempty"`
	Pending    []PendingNotice `json:"pending"`
}

// PendingNotice is one notice not yet delivered everywhere. At is when the
// condition changed, so a retry sends the same event. Delivered names the
// channels that already have it; a retry skips them.
type PendingNotice struct {
	Kind        string    `json:"kind"`
	Phase       string    `json:"phase,omitempty"`
	At          time.Time `json:"at"`
	LastSuccess time.Time `json:"last_success,omitzero"`
	Delivered   []string  `json:"delivered"`
}

// maxPendingNotices bounds the list when a channel stays unreachable. The
// oldest notices are dropped first.
const maxPendingNotices = 8

// State is the whole content of the state file.
type State struct {
	Format  string `json:"format"`
	Version int    `json:"version"`
	// Current is a run that has not finished: in progress, or waiting for the
	// next invocation to restart the service or retry sealing, upload or cleanup.
	Current     *Attempt `json:"current,omitempty"`
	LastAttempt *Attempt `json:"last_attempt,omitempty"`
	LastSuccess *Attempt `json:"last_success,omitempty"`
	// Completed are uploaded operations whose local archive is still kept,
	// oldest first. RetainedFailed are failed captures kept for inspection.
	Completed      []string `json:"completed_operations"`
	RetainedFailed []string `json:"retained_failed_operations"`
	PruneError     string   `json:"prune_error,omitempty"`
	Alert          *Alert   `json:"alert,omitempty"`
}

// Load reads the state file. A missing file is an empty state.
func Load(dir string) (State, error) {
	state := State{Format: stateFormat, Version: stateVersion, Completed: []string{}, RetainedFailed: []string{}}
	f, err := os.Open(filepath.Join(dir, stateName))
	if os.IsNotExist(err) {
		return state, nil
	}
	if err != nil {
		return state, fmt.Errorf("cannot read backup state: %w", err)
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, stateLimit+1))
	if err != nil || len(raw) > stateLimit {
		return state, errors.New("backup state is unreadable or too large")
	}
	var saved State
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err = decoder.Decode(&saved); err != nil || saved.Format != stateFormat {
		return state, errors.New("backup state is not a valid state file; preserve it and investigate before running again")
	}
	if saved.Version != 1 && saved.Version != stateVersion {
		return state, errors.New("backup state was written by a different release of the coordinator")
	}
	saved.Version = stateVersion
	if saved.Completed == nil {
		saved.Completed = []string{}
	}
	if saved.RetainedFailed == nil {
		saved.RetainedFailed = []string{}
	}
	if saved.Alert != nil && saved.Alert.Pending == nil {
		saved.Alert.Pending = []PendingNotice{}
	}
	return saved, nil
}

// save replaces the state file durably: a reader sees the old or the new
// content, and the new content survives a crash once save returns.
func save(dir string, state State) error {
	raw, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return err
	}
	temp, err := os.CreateTemp(dir, ".state-*.tmp")
	if err != nil {
		return fmt.Errorf("cannot write backup state: %w", err)
	}
	name := temp.Name()
	_, err = temp.Write(append(raw, '\n'))
	if err == nil {
		// Group-readable: in a setgid state directory the service group can read the status.
		err = temp.Chmod(0640)
	}
	if err == nil {
		err = temp.Sync()
	}
	if closeErr := temp.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		err = os.Rename(name, filepath.Join(dir, stateName))
	}
	if err != nil {
		os.Remove(name)
		return fmt.Errorf("cannot write backup state: %w", err)
	}
	return syncDirectory(dir)
}

func syncDirectory(dir string) error {
	if runtime.GOOS == "windows" {
		return nil // directories cannot be synced there; the coordinator itself is Linux-only
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
