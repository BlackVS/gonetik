// Package domain holds Gonetik's core entities. It has no dependencies on
// storage, transport, or drivers — every other layer maps to and from these
// types.
package domain

import (
	"fmt"
	"time"
)

// DeviceStatus is the last known reachability of a device.
type DeviceStatus string

const (
	StatusUnknown     DeviceStatus = "unknown"
	StatusUp          DeviceStatus = "up"
	StatusUnreachable DeviceStatus = "unreachable"
	StatusAuthFailed  DeviceStatus = "auth_failed"
)

// Device is one managed router.
type Device struct {
	ID           int64
	InstanceID   string `json:"-"` // persistent row identity; numeric IDs can be reused
	Name         string
	Address      string
	Port         int
	Driver       string // driver registry name, e.g. "routeros"
	CredentialID int64
	Status       DeviceStatus
	Tags         []string

	// Facts refreshed on every successful connect.
	OSVersion string
	Board     string
	Serial    string
	Arch      string
	LastSeen  time.Time

	// Update availability, refreshed by update_check jobs.
	LatestVersion     string
	UpdateChannel     string
	FirmwareCurrent   string
	FirmwareAvailable string
	FirmwareLastKnown string `json:",omitempty"` // Historical only. Never an update target.
	UpdateAvailable   bool
	UpdateCheckedAt   time.Time

	// AuditFingerprint is a stable digest of the device's last audited active
	// findings, set by config_audit jobs. It is how the scheduled audit
	// notifies only when the findings actually change instead of on every run —
	// a standing finding must not nag. "" means clean or never audited.
	AuditFingerprint string

	CreatedAt time.Time
	UpdatedAt time.Time
}

// Credential is a reusable SSH credential set. Secret material is stored
// encrypted; this struct carries it decrypted only in memory.
type Credential struct {
	ID       int64
	Name     string
	Username string
	Password string
	KeyPEM   []byte
	KeyPass  string
}

// String implements fmt.Stringer, redacting secret material so an
// accidental log/Printf ("%v", "%+v") of a Credential never leaks a
// password or private key. Access the fields directly if you actually need
// the secret values.
func (c Credential) String() string {
	return fmt.Sprintf("Credential{ID:%d Name:%q Username:%q Password:<redacted> KeyPEM:<redacted> KeyPass:<redacted>}",
		c.ID, c.Name, c.Username)
}

// SnapshotReason records why a config snapshot was taken.
type SnapshotReason string

const (
	ReasonScheduled  SnapshotReason = "scheduled"
	ReasonManual     SnapshotReason = "manual"
	ReasonPreChange  SnapshotReason = "pre_change"
	ReasonPostChange SnapshotReason = "post_change"
)

// ConfigSnapshot is one /export capture. Raw is stored verbatim; Canonical is
// the order-normalized form used for change detection (see internal/snapshot).
type ConfigSnapshot struct {
	Protected bool
	ID        int64
	DeviceID  int64
	TakenAt   time.Time
	CheckedAt time.Time // latest successful export matching this configuration revision
	SHA256    string    // hash of the canonical form
	Raw       string
	Canonical string
	OSVersion string
	Changed   bool
	Reason    SnapshotReason
	JobRunID  int64
	// Sensitive marks a snapshot taken with `/export show-sensitive`: its body
	// holds cleartext secrets, and snapshots are compressed but not encrypted.
	// Surfaces that hand config text to a non-human consumer (the MCP server)
	// refuse to serve these bodies.
	Sensitive bool
}

// ExportMode labels the snapshot history used for comparison.
func (s ConfigSnapshot) ExportMode() string {
	if s.Sensitive {
		return "Sensitive"
	}
	return "Plain"
}

// BinaryBackup is metadata for one pulled .backup file; the blob itself lives
// encrypted in the blob store under BlobID.
type BinaryBackup struct {
	Protected bool
	ID        int64
	DeviceID  int64
	TakenAt   time.Time
	OSVersion string
	BlobID    string
	SHA256    string
	SizeBytes int64
	Reason    string
}

// JobKind enumerates schedulable work.
type JobKind string

const (
	JobConfigBackup JobKind = "config_backup"
	JobBinaryBackup JobKind = "binary_backup"
	JobExternalCopy JobKind = "external_copy"
	JobUpdateCheck  JobKind = "update_check"
	JobFacts        JobKind = "facts"
	// JobConfigAudit runs the offline config audit over a device's latest
	// snapshot on a schedule, and notifies when the active findings change —
	// the regularly-checks-for-wrong-config agent. Offline: no dial.
	JobConfigAudit     JobKind = "config_audit"
	JobDNSForwarders   JobKind = "dns_forwarders"
	JobSecurityCheck   JobKind = "security_check"
	JobSecurityRefresh JobKind = "security_refresh"
	JobReport          JobKind = "report"
)

// JobState is the lifecycle of one queued device task.
type JobState string

const (
	JobQueued    JobState = "queued"
	JobRunning   JobState = "running"
	JobSucceeded JobState = "succeeded"
	JobFailed    JobState = "failed"
	JobCancelled JobState = "cancelled"
)

// JobDefinition is a scheduled job: a cron expression plus a target selector
// expanded to per-device JobRuns at fire time.
type JobDefinition struct {
	ID       int64
	Name     string
	Kind     JobKind
	CronExpr string
	Targets  TargetSelector
	Params   map[string]string
	Enabled  bool
}

// TargetSelector picks devices by explicit ID, group, or tag (union).
type TargetSelector struct {
	Devices []int64  `json:"devices,omitempty"`
	Groups  []string `json:"groups,omitempty"`
	Tags    []string `json:"tags,omitempty"`
}

// JobRun is one unit of work against one device — the durable queue row.
type JobRun struct {
	ProtectBackup bool
	ID            int64
	DefinitionID  int64 // 0 for ad-hoc runs
	Kind          JobKind
	DeviceID      int64
	State         JobState
	Attempt       int
	QueuedAt      time.Time
	StartedAt     time.Time
	FinishedAt    time.Time
	// NextAttempt is set on a queued run awaiting its retry backoff after a
	// transient failure; zero otherwise.
	NextAttempt time.Time
	Error       string
	Output      string
}

// FactScope names what a DeclaredFact is about.
type FactScope string

const (
	// FactDevice: Subject is a device name.
	FactDevice FactScope = "device"
	// FactPath: Subject is a site-pair ("ua<->gb"). For the N3 overlay renderer
	// — not consumed yet.
	FactPath FactScope = "path"
	// FactLink: Subject is a specific link/tunnel id. Not consumed yet.
	FactLink FactScope = "link"
)

// Kinds of declared fact. Only KindAuditAck has a consumer today.
const (
	// KindAuditAck accepts a config-audit finding: Scope=device, Subject=device
	// name, Key=the rule id. The audit moves matching findings to its
	// acknowledged list instead of counting them as active.
	KindAuditAck = "audit-ack"
)

// DeclaredFact is an operator-stated truth gonetik cannot discover for itself:
// intent, or a fact about the world outside the routers. Every fact is dated
// and attributed, and may expire — a claim about the outside world is
// perishable, and an expired fact is treated as absent so a workaround cannot
// outlive the problem it was declared for. See the roadmap's S0b.
type DeclaredFact struct {
	ID         int64
	Scope      FactScope
	Subject    string
	Kind       string
	Key        string
	Value      string
	Reason     string
	DeclaredBy string
	DeclaredAt time.Time
	// ExpiresAt is zero for a standing fact that never expires.
	ExpiresAt time.Time
}

// Active reports whether the fact is in force at time t (not yet expired).
func (f DeclaredFact) Active(t time.Time) bool {
	return f.ExpiresAt.IsZero() || f.ExpiresAt.After(t)
}

// WGProfile is a WireGuard server interface gonetik tracks on a device.
type WGProfile struct {
	ID           int64
	DeviceID     int64
	IfaceName    string
	ListenPort   int
	DevicePubKey string
	AddressCIDR  string
	EndpointHost string
}

// WGPeer is a road-warrior client peer gonetik enrolled.
type WGPeer struct {
	ID            int64
	ProfileID     int64
	Name          string
	PublicKey     string
	AllowedIPs    string
	ClientAddress string
	RouterPeerID  string // the peer's id on the router (for remove/disable)
	Disabled      bool
	CreatedAt     time.Time
}

// AuditEntry records one action, mutating or not, with its full context.
type AuditEntry struct {
	ID       int64
	At       time.Time
	Actor    string // token name | "cli" | "mcp:<client>" | "system"
	Action   string
	DeviceID int64
	Detail   string // JSON
	Mutating bool
}
