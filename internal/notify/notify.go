// Package notify owns notification intent, saved settings and delivery contracts.
// Concrete network adapters are supplied by the compiled edition.
package notify

import (
	"context"
	"time"
)

// Event is one notification payload.
type Event struct {
	SecurityAffected   int        `json:"security_affected,omitempty"`
	SecurityPending    int        `json:"security_pending,omitempty"`
	SecurityUnassessed int        `json:"security_unassessed,omitempty"`
	StorageID          int64      `json:"storage_id,omitempty"`
	StorageCategory    string     `json:"storage_category,omitempty"`
	StorageState       string     `json:"storage_state,omitempty"`
	EventID            string     `json:"event_id,omitempty"` // stable across backup-alert delivery retries
	InstanceState      string     `json:"instance_state,omitempty"`
	InstancePhase      string     `json:"instance_phase,omitempty"`
	DefinitionID       int64      `json:"definition_id,omitempty"`
	RunID              int64      `json:"run_id,omitempty"`
	BackupType         string     `json:"backup_type,omitempty"`
	LastSuccess        *time.Time `json:"last_success,omitempty"`
	DueAt              *time.Time `json:"due_at,omitempty"`
	Type               string     `json:"type"` // config_changed | update_available | audit_findings | audit_clean | backup_failed | backup_recovered | backup_overdue
	Device             string     `json:"device"`
	DeviceID           int64      `json:"device_id"`
	SnapshotID         int64      `json:"snapshot_id,omitempty"`
	At                 time.Time  `json:"at"`
	Diff               string     `json:"diff,omitempty"`
	Version            string     `json:"version,omitempty"` // update_available: the offered version
	// Summary is a short human line for events that carry no single value —
	// audit_findings puts its finding counts and headline here.
	Summary string `json:"summary,omitempty"`
}

// Notifier delivers events.
type Notifier interface {
	Notify(ctx context.Context, e Event) error
}

// Destination binds an opaque delivery identity to immutable configuration.
// Callers must not change either field or the notifier while an engine runs.
type Destination struct {
	ID       string
	Notifier Notifier
}

// Nop discards events (no webhook configured).
type Nop struct{}

// Notify implements Notifier.
func (Nop) Notify(context.Context, Event) error { return nil }

const InstanceBackup = "instance_backup"
