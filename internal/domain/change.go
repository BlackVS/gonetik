package domain

import (
	"strings"
	"time"
)

// ChangePlanState is the lifecycle of a config change plan.
type ChangePlanState string

const (
	ChangeDraft     ChangePlanState = "draft"
	ChangePreviewed ChangePlanState = "previewed"
	ChangeApplying  ChangePlanState = "applying"
	ChangeDone      ChangePlanState = "done"
	ChangeFailed    ChangePlanState = "failed"
	// ChangeRollingBack marks a rollback in flight. Like ChangeApplying it is
	// an in-progress state, and it exists for the same reason: it is what a
	// second rollback (a double-clicked button, a retried REST call) collides
	// with instead of restoring and rebooting every device a second time.
	ChangeRollingBack ChangePlanState = "rolling_back"
	ChangeRolledBack  ChangePlanState = "rolled_back"
)

// InProgress reports whether a plan is mid-apply or mid-rollback. Both states
// mean a routine is actively touching devices for this plan, so nothing else —
// another apply, a rollback, or a preview that would reset the state machine —
// may proceed until it finishes.
func (s ChangePlanState) InProgress() bool {
	return s == ChangeApplying || s == ChangeRollingBack
}

// ChangeDeviceState is one device's progress within a change plan.
type ChangeDeviceState string

const (
	ChangeDevPending    ChangeDeviceState = "pending"
	ChangeDevPreviewed  ChangeDeviceState = "previewed"
	ChangeDevApplied    ChangeDeviceState = "applied"
	ChangeDevFailed     ChangeDeviceState = "failed"
	ChangeDevSkipped    ChangeDeviceState = "skipped"
	ChangeDevRolledBack ChangeDeviceState = "rolled_back"
)

// ChangePlan is a set of RouterOS commands to apply to selected devices,
// safely (pre-change backup, safe-mode apply, post-change verification).
type ChangePlan struct {
	ID        int64
	Title     string
	Script    string // newline-separated RouterOS command lines
	Kind      ChangePlanKind
	State     ChangePlanState
	CreatedBy string
	CreatedAt time.Time
}

// ChangePlanKind records the recovery classification of a plan.
type ChangePlanKind string

const (
	ChangeKindPlain    ChangePlanKind = ""
	ChangeKindFirewall ChangePlanKind = "firewall"
	ChangeKindGuarded  ChangePlanKind = "guarded" // effects cannot be proven non-firewall
)

// ChangePlanDevice is one device's slot in a change plan.
type ChangePlanDevice struct {
	PlanID            int64
	DeviceID          int64
	PreviewDiff       string
	PreSnapshotID     int64
	PreBinaryBackupID int64
	State             ChangeDeviceState
	Error             string
	// WatchdogWarning records a recovery watchdog that could not be armed
	// before the apply, or — the case that matters — could not be disarmed
	// after a successful one: the device will restore its pre-change state and
	// reboot when the window ends, silently reverting a change this row calls
	// applied. Persisted so the contradiction outlives the request that
	// produced it.
	WatchdogWarning string
}

// ScriptLines splits a plan's script into executable command lines, dropping
// blank lines and # comments.
func (p ChangePlan) ScriptLines() []string {
	var out []string
	for _, raw := range strings.Split(p.Script, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		out = append(out, line)
	}
	return out
}
