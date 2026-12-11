// Package securityview defines common recorded security evidence. It contains
// no report rendering or delivery implementation.
package securityview

import (
	"github.com/BlackVS/gonetik/internal/configaudit"
	"github.com/BlackVS/gonetik/internal/securityfeed"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
	"time"
)

type SecuritySourceStatus struct {
	Source      string `json:"source"`
	FetchedAt   string `json:"fetched_at"`
	AttemptedAt string `json:"attempted_at"`
	Error       string `json:"error,omitempty"`
	Stale       bool   `json:"stale"`
}

type SecurityFinding struct {
	DecisionToken  string                      `json:"decision_token,omitempty"`
	ManualDecision *sqlite.SecurityDecision    `json:"manual_decision,omitempty"`
	Unavailable    bool                        `json:"unavailable"`
	Fresh          bool                        `json:"fresh"`
	Conflict       bool                        `json:"conflict"`
	Declined       bool                        `json:"declined"`
	Record         securityfeed.Record         `json:"record"`
	Applicability  securityfeed.Applicability  `json:"applicability"`
	Evidence       []securityfeed.Record       `json:"evidence"`
	SameTrainFixes []securityfeed.FixedRelease `json:"same_train_fixes"`
}

type DeviceSecurityReport struct {
	ManualApplicable    int                    `json:"manual_applicable"`
	ManualNotApplicable int                    `json:"manual_not_applicable"`
	TriageVersion       int                    `json:"triage_version"`
	Unavailable         int                    `json:"unavailable"`
	EvidenceClassified  bool                   `json:"evidence_classified"`
	VersionKnown        bool                   `json:"version_known"`
	Contextual          int                    `json:"contextual"`
	Conflicts           int                    `json:"conflicts"`
	Declined            int                    `json:"declined"`
	Resolved            []string               `json:"resolved,omitempty"`
	Context             SecurityContext        `json:"context"`
	InventoryCheckedAt  time.Time              `json:"inventory_checked_at"`
	DeviceID            int64                  `json:"device_id"`
	Version             string                 `json:"version"`
	CheckedAt           time.Time              `json:"checked_at"`
	Sources             []SecuritySourceStatus `json:"sources"`
	Findings            []SecurityFinding      `json:"findings"`
	ReleaseNotes        []securityfeed.Record  `json:"release_notes"`
	Affected            int                    `json:"affected"`
	Unassessed          int                    `json:"unassessed"`
	SourcesHealthy      bool                   `json:"sources_healthy"`
}

type SecurityContext struct {
	Configuration          *ConfigAuditReport `json:"configuration,omitempty"`
	ConfigurationStatus    string             `json:"configuration_status"`
	ConfigurationCheckedAt time.Time          `json:"configuration_checked_at"`
	BinaryBackupID         int64              `json:"binary_backup_id,omitempty"`
	BinaryTakenAt          time.Time          `json:"binary_taken_at"`
	BinaryStatus           string             `json:"binary_status"`
}

type AckedFinding struct {
	Finding    configaudit.Finding `json:"finding"`
	Reason     string              `json:"reason,omitempty"`
	DeclaredBy string              `json:"declared_by,omitempty"`
}

type ConfigAuditReport struct {
	SnapshotTakenAt   time.Time             `json:"snapshot_taken_at"`
	SnapshotCheckedAt time.Time             `json:"snapshot_checked_at"`
	SnapshotID        int64                 `json:"snapshot_id"`
	Findings          []configaudit.Finding `json:"findings"`
	OK                bool                  `json:"ok"`
	// Acknowledged holds findings the operator has accepted via a declared
	// audit-ack (see domain.DeclaredFact). They are reported, not hidden — an
	// accepted risk is still a risk someone should be able to see and revisit —
	// but they do not count against OK.
	Acknowledged []AckedFinding `json:"acknowledged,omitempty"`
	// OSVersion is the RouterOS version the audited snapshot was captured from,
	// "" when the snapshot predates version capture. It is reported rather than
	// merely used because it changes what the audit could even look for.
	OSVersion string `json:"os_version,omitempty"`
	// LegacyDeclined is set when legacy rules were requested but the snapshot
	// carries no version. Those rules are version-aware by construction — the
	// same construct is a fossil on one release and correct on another — so
	// without a version they decline, and an operator who asked for a legacy
	// audit and got "OK" deserves to know they got silence, not a clean bill.
	LegacyDeclined bool     `json:"legacy_declined,omitempty"`
	Incomplete     []string `json:"incomplete,omitempty"`
}
