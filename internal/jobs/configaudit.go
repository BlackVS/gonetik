package jobs

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/BlackVS/gonetik/internal/securityview"
	"sort"
	"strings"
	"time"

	"github.com/BlackVS/gonetik/internal/configaudit"
	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/notify"
	"github.com/BlackVS/gonetik/internal/rosver"
	"github.com/BlackVS/gonetik/internal/snapshot"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
)

// AckedFinding is a finding an operator has accepted (a declared audit-ack),
// carried through so a surface can show it as acknowledged rather than dropping
// it silently — the reason and author are the point.
type AckedFinding = securityview.AckedFinding

// ConfigAuditReport is one device's offline audit result.
type ConfigAuditReport = securityview.ConfigAuditReport

// AuditDeviceConfig runs the offline rule set over a device's latest stored
// canonical snapshot. Fully offline: no dial, no claim — run a config backup
// first for fresh results.
//
// cats selects which rule categories to run; none means every category. The
// device's RouterOS version travels with the config, because the legacy rules
// cannot judge without it. Findings the operator has accepted (declared
// audit-acks) are moved to Acknowledged and do not count against OK.
func (e *Engine) AuditDeviceConfig(ctx context.Context, deviceID int64, cats ...configaudit.Category) (ConfigAuditReport, error) {
	return e.auditConfigSnapshot(ctx, deviceID, 0, cats...)
}

func (e *Engine) auditConfigSnapshot(ctx context.Context, deviceID, snapshotID int64, cats ...configaudit.Category) (ConfigAuditReport, error) {
	var meta domain.ConfigSnapshot
	var err error
	if snapshotID == 0 {
		snapshotID, err = e.Store.LatestCollectedSnapshot(ctx, deviceID)
	}
	if err == nil && snapshotID == 0 {
		err = errors.New("No configuration backup is available. Create one or wait for scheduled collection.")
	}
	if err == nil {
		meta, err = e.Store.GetSnapshotMeta(ctx, snapshotID)
	}
	if err != nil {
		return ConfigAuditReport{}, err
	}
	dev, err := e.Store.GetDevice(ctx, deviceID)
	if err != nil {
		return ConfigAuditReport{}, err
	}
	if meta.DeviceID != deviceID {
		return ConfigAuditReport{}, errors.New("configuration belongs to another router")
	}

	_, compressed, err := e.Store.SnapshotBlobs(ctx, snapshotID)
	if err != nil {
		return ConfigAuditReport{}, err
	}
	canon, err := snapshot.Decompress(compressed)
	if err != nil {
		return ConfigAuditReport{}, err
	}
	board, name := dev.Board, dev.Name
	rules := configaudit.RulesFor(cats...)
	findings := configaudit.RunOnDevice(canon, meta.OSVersion, board, rules)

	var acks map[string]domain.DeclaredFact
	if name != "" {
		acks, err = e.Store.ActiveAuditAcks(ctx, name)
		if err != nil {
			return ConfigAuditReport{}, err
		}
	}

	rep := ConfigAuditReport{SnapshotID: meta.ID, OSVersion: meta.OSVersion, SnapshotTakenAt: meta.TakenAt, SnapshotCheckedAt: meta.CheckedAt}
	if !ConfigVersionsMatch(meta.OSVersion, dev.OSVersion) {
		rep.Incomplete = append(rep.Incomplete, fmt.Sprintf("Historical configuration: captured RouterOS %q, current recorded RouterOS %q. Refresh inventory if unknown and collect a matching configuration backup before a current check.", meta.OSVersion, dev.OSVersion))
	}
	for _, f := range findings {
		if ack, ok := acks[f.RuleID]; ok {
			rep.Acknowledged = append(rep.Acknowledged, AckedFinding{
				Finding: f, Reason: ack.Reason, DeclaredBy: ack.DeclaredBy,
			})
			continue
		}
		rep.Findings = append(rep.Findings, f)
	}
	rep.OK = len(rep.Findings) == 0
	_, versionErr := configaudit.ParseVersion(meta.OSVersion)
	exportMode := "plain"
	if meta.Sensitive {
		exportMode = "sensitive"
	}
	if versionErr != nil && configaudit.IncludesSecurity(cats...) {
		rep.Incomplete = append(rep.Incomplete, fmt.Sprintf("Version-dependent security checks require a recorded, valid RouterOS version; take a fresh %s configuration backup, then run Config checks again.", exportMode))
	}
	if versionErr != nil && configaudit.IncludesLegacy(cats...) {
		rep.LegacyDeclined = true
		rep.Incomplete = append(rep.Incomplete, fmt.Sprintf("Legacy rules require a recorded, valid RouterOS version; take a fresh %s configuration backup, then run Config checks again.", exportMode))
	}
	if configaudit.IncludesLegacy(cats...) && configaudit.SwitchVLANAssessmentDeclined(canon, board) {
		rep.Incomplete = append(rep.Incomplete, "Switch VLAN assessment requires a recognized board model; refresh inventory or review these entries manually.")
	}
	if len(rep.Incomplete) > 0 {
		rep.OK = false
	}
	return rep, nil
}

// auditFingerprint is a stable digest of a report's ACTIVE findings — the same
// findings in any order produce the same fingerprint, and acknowledging one
// changes it. "" means no active findings (clean). It is what lets a scheduled
// audit notify only when the findings change, never on a standing one.
func auditFingerprint(rep ConfigAuditReport) string {
	if len(rep.Findings) == 0 {
		return ""
	}
	keys := make([]string, 0, len(rep.Findings))
	for _, f := range rep.Findings {
		// rule id + severity + message: a rule that starts firing on a new
		// section, or at a new severity, is a real change worth a notification.
		keys = append(keys, string(f.Severity)+"|"+f.RuleID+"|"+f.Message)
	}
	sort.Strings(keys)
	sum := sha256.Sum256([]byte(strings.Join(keys, "\n")))
	return hex.EncodeToString(sum[:])
}

// auditSummary is the one-line human form of a report: the active-finding
// counts by severity, plus acknowledged.
func auditSummary(rep ConfigAuditReport) string {
	if len(rep.Incomplete) > 0 {
		reasons := strings.Join(rep.Incomplete, " ")
		rep.Incomplete = nil
		rep.OK = false
		return "incomplete assessment: " + reasons + "; " + auditSummary(rep)
	}
	if rep.OK {
		s := "clean"
		if n := len(rep.Acknowledged); n > 0 {
			s += fmt.Sprintf(" (%d acknowledged)", n)
		}
		return s
	}
	var high, med, low int
	for _, f := range rep.Findings {
		switch f.Severity {
		case configaudit.SevHigh:
			high++
		case configaudit.SevMedium:
			med++
		default:
			low++
		}
	}
	s := fmt.Sprintf("%d finding(s): %d high, %d medium, %d low", len(rep.Findings), high, med, low)
	if n := len(rep.Acknowledged); n > 0 {
		s += fmt.Sprintf("; %d acknowledged", n)
	}
	return s
}

// configAuditTask is the scheduled config-audit agent: it audits a device's
// latest stored snapshot (offline — no dial), records the finding summary as
// the run's output, and notifies ONLY when the active-finding set has changed
// since the last audit. A standing finding is recorded every run but never
// re-notified — nagging is exactly how an audit teaches people to ignore it.
func configAuditTask(ctx context.Context, e *Engine, run domain.JobRun) (string, error) {
	dev, err := e.Store.GetDevice(ctx, run.DeviceID)
	if err != nil {
		return "", err
	}
	rep, err := e.recordConfigCheck(ctx, run.DeviceID, run.ID)
	if err != nil {
		// "no snapshot" is not a failure of the audit — the device simply has
		// no config to audit yet. Report it and move on.
		if err.Error() == "no snapshot" {
			return "no snapshot yet — run a config backup first", nil
		}
		return "", err
	}

	return e.notifyConfigCheck(ctx, dev, rep), nil
}

func (e *Engine) notifyConfigCheck(ctx context.Context, dev domain.Device, rep ConfigAuditReport) string {
	if len(rep.Incomplete) > 0 && len(rep.Findings) == 0 {
		return auditSummary(rep)
	}
	fp := auditFingerprint(rep)
	summary := auditSummary(rep)

	if fp != dev.AuditFingerprint {
		// The findings changed since last time. Notify — findings appearing or
		// worsening, or clearing (fp becomes "").
		evType := "audit_findings"
		if fp == "" {
			evType = "audit_clean"
		}
		if nerr := e.Notifier.Notify(ctx, notify.Event{
			Type: evType, Device: dev.Name, DeviceID: dev.ID,
			At: time.Now().UTC(), SnapshotID: rep.SnapshotID, Summary: summary,
		}); nerr != nil {
			e.Logger.Warn("audit notify failed", "device", dev.Name, "error", nerr)
		}
		if serr := e.Store.SetDeviceAuditFingerprint(ctx, dev.ID, fp); serr != nil {
			e.Logger.Warn("could not record audit fingerprint", "device", dev.Name, "error", serr)
		}
	}
	return summary
}

// RecordConfigCheck publishes a complete offline assessment for the fleet view.
// Filtered CLI/API evaluations remain read-only and cannot replace this result.
func (e *Engine) RecordConfigCheck(ctx context.Context, id int64) (ConfigAuditReport, error) {
	return e.recordConfigCheck(ctx, id, 0)
}

func (e *Engine) recordConfigCheck(ctx context.Context, id, runID int64) (ConfigAuditReport, error) {
	return e.recordConfigSnapshotCheck(ctx, id, runID, 0)
}

func (e *Engine) recordConfigSnapshotCheck(ctx context.Context, id, runID, snapshotID int64) (rep ConfigAuditReport, resultErr error) {
	started := time.Now().UTC()
	defer func() {
		if resultErr != nil {
			saveCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer cancel()
			if err := e.Store.RecordConfigCheckAttempt(saveCtx, id, started, "Configuration check could not complete. Refresh inventory and collect a matching configuration backup; see run history for details."); err != nil {
				e.Logger.Warn("could not record config check attempt", "device", id, "error", err)
			}
		}
	}()
	revision, err := e.Store.ConfigCheckRevision(ctx, id)
	if err != nil {
		return ConfigAuditReport{}, err
	}
	if snapshotID == 0 {
		snapshotID, err = e.Store.LatestCollectedSnapshot(ctx, id)
		if err != nil {
			return ConfigAuditReport{}, err
		}
	}
	meta, err := e.Store.GetSnapshotMeta(ctx, snapshotID)
	if err != nil {
		return ConfigAuditReport{}, errors.New("No readable configuration backup. Create one or wait for scheduled collection.")
	}
	until, err := e.Store.ConfigCheckValidUntil(ctx, id, meta.Sensitive, meta.CheckedAt)
	if err != nil {
		return ConfigAuditReport{}, err
	}
	dev, err := e.Store.GetDevice(ctx, id)
	if err != nil {
		return ConfigAuditReport{}, err
	}
	if !ConfigVersionsMatch(meta.OSVersion, dev.OSVersion) {
		return ConfigAuditReport{}, fmt.Errorf("Configuration RouterOS %q does not match current recorded RouterOS %q. Refresh inventory if unknown and collect a matching configuration backup.", meta.OSVersion, dev.OSVersion)
	}
	acks, err := e.Store.ActiveAuditAcks(ctx, dev.Name)
	if err != nil {
		return ConfigAuditReport{}, err
	}
	for _, ack := range acks {
		if !ack.ExpiresAt.IsZero() && ack.ExpiresAt.Before(until) {
			until = ack.ExpiresAt
		}
	}
	rep, auditErr := e.auditConfigSnapshot(ctx, id, snapshotID)
	if auditErr != nil {
		return rep, auditErr
	}
	if len(rep.Incomplete) > 0 {
		previous, err := e.Store.ConfigCheck(ctx, id)
		if err != nil {
			return rep, err
		}
		if previous != nil {
			if err := e.Store.RecordConfigCheckAttempt(ctx, id, started, "The latest assessment is incomplete. The previous result is retained; refresh inventory and configuration before checking again."); err != nil {
				return rep, err
			}
			return rep, nil
		}
	}
	record := sqlite.ConfigCheck{DeviceID: id, RunID: runID, Revision: revision, RulesVersion: sqlite.ConfigCheckRulesVersion, CheckedAt: started, ValidUntil: until, Complete: auditErr == nil && len(rep.Incomplete) == 0, Acknowledged: len(rep.Acknowledged)}
	for _, f := range rep.Findings {
		if f.Severity == configaudit.SevHigh {
			record.High++
		} else {
			record.Warnings++
		}
	}
	record.Report, err = json.Marshal(rep)
	if err != nil {
		return rep, err
	}
	if err = e.Store.SaveConfigCheck(ctx, record); err != nil {
		return rep, err
	}
	return rep, auditErr
}

// ConfigVersionsMatch requires two valid, equal RouterOS builds.
func ConfigVersionsMatch(captured, current string) bool {
	a, ea := configaudit.ParseVersion(captured)
	b, eb := configaudit.ParseVersion(current)
	return ea == nil && eb == nil && rosver.Compare(a, b) == 0
}
