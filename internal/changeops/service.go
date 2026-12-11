// Package changeops defines the optional configuration-change application contract.
package changeops

import (
	"context"
	"errors"
	"github.com/BlackVS/gonetik/internal/backupops"
	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/driver"
	"github.com/BlackVS/gonetik/internal/events"
	"github.com/BlackVS/gonetik/internal/secret"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
	"log/slog"
	"time"
)

type ChangePreview struct {
	Device   string
	Lines    []string
	Sections map[string]string // affected section path -> its current export
	// SectionsWithheld is set when the device's latest snapshot was captured
	// with show-sensitive: its section bodies carry cleartext passwords, keys
	// and PSKs, and a preview is served to the read scope (and stored in
	// preview_diff, which the read scope can also fetch). The commands are
	// still shown — only the current state is withheld, exactly as the MCP
	// server does it.
	SectionsWithheld bool
	// RecoveryWindow is the device's current TCP dead-session timeout — the
	// worst-case time a self-cutting change would take to auto-revert if it
	// severs the management link. "" if it could not be read.
	RecoveryWindow string
}

type ChangeApplyOptions struct {
	Force bool // required to apply to more than MassChangeThreshold devices
	// DeadMan, if > 0, arms a device-side recovery watchdog before applying:
	// the device saves a recovery point and schedules an automatic restore
	// after this window, so a change that blackholes the management plane is
	// recovered by the device itself (deterministically, no network needed).
	// It is disarmed as soon as the change is confirmed good. 0 disables it.
	DeadMan time.Duration
	// RequireWatchdog makes the watchdog mandatory rather than best-effort:
	// if it cannot be armed on a device, that device's apply fails before any
	// command runs, instead of proceeding with only a warning. Needs a
	// DeadMan window > 0.
	RequireWatchdog bool
	// VerifyReconnect makes a successful apply prove that gonetik can still
	// open a FRESH session to the device before the watchdog is disarmed.
	// The apply session itself is no witness: it is an established
	// connection, and any sane input chain accepts established traffic
	// first, so a change that drops every new connection — a firewall policy
	// whose management sources are wrong — looks like a clean success from
	// inside it. One fresh session is not enough either: the lab's locked-out
	// CHR answered the probe that ran right after the apply and refused the
	// one ten seconds later, so the path must stay up for a span (see
	// reconnectSustain). A device that never holds keeps its watchdog and
	// restores the pre-change recovery point at window end. Needs DeadMan.
	VerifyReconnect bool
}

type ChangeResult struct {
	Device      string
	State       domain.ChangeDeviceState
	PreSnapshot int64
	PostDiff    string
	Error       string
	// WatchdogWarning is non-empty when a device-side recovery watchdog was
	// requested (DeadMan > 0) but could not be armed — the change proceeded
	// without that safety net — or could not be disarmed after a successful
	// apply, in which case the device will auto-restore its pre-change state
	// when the window ends unless the operator removes the named scheduler.
	WatchdogWarning string
}

type ChangeRollbackResult struct {
	Device   string
	State    domain.ChangeDeviceState
	BackupID int64  // the pre-change binary backup restored
	Skipped  string // why nothing was attempted; "" when a restore ran
	Error    string
}

const MassChangeThreshold = 5

var ErrLockedOut = errors.New("device locked gonetik out")

type Service interface {
	PlanChange(context.Context, string, string, string, domain.TargetSelector) (int64, error)
	PreviewChange(context.Context, int64) ([]ChangePreview, error)
	ApplyChange(context.Context, int64, ChangeApplyOptions) ([]ChangeResult, error)
	RollbackChange(context.Context, int64, []int64) ([]ChangeRollbackResult, error)
}

// Runtime keeps existing device leases, backups, restores and audit/event writes
// under the core engine. The module owns the change orchestration.
type Runtime struct {
	Store                   *sqlite.Store
	Logger                  *slog.Logger
	Dial                    func(context.Context, domain.Device) (driver.Session, error)
	Box                     func() *secret.Box
	ClaimDevice             func(context.Context, int64) (context.Context, func(), error)
	LatestCanonicalSnapshot func(context.Context, int64) (string, domain.ConfigSnapshot, error)
	BackupDevice            func(context.Context, domain.Device, bool, domain.SnapshotReason, int64) (backupops.BackupResult, error)
	BinaryBackup            func(context.Context, domain.Device, string) (backupops.BinaryBackupResult, error)
	Restore                 func(context.Context, int64) (backupops.RestoreResult, error)
	WaitForReturn           func(context.Context, domain.Device, time.Duration) (driver.Facts, error)
	UpdateFacts             func(context.Context, int64, driver.Facts) error
	SetPlanState            func(context.Context, int64, domain.ChangePlanState)
	SetDeviceResult         func(context.Context, int64, int64, domain.ChangeDeviceState, int64, int64, string, string)
	Emit                    func(events.Event)
	Unreachable             error
}

// FirewallDeadMan is the minimum watchdog window for a firewall change.
const FirewallDeadMan = 3 * time.Minute
