package jobs

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/BlackVS/gonetik/internal/notify"
	"github.com/BlackVS/gonetik/internal/securityfeed"
)

var errSecurityDeliveryRetry = errors.New("security notification delivery failed; check saved destination settings")

func securityFingerprint(report DeviceSecurityReport) string {
	var keys []string
	for _, f := range report.Findings {
		if f.Applicability != securityfeed.Affected {
			continue
		}
		identity := f.Record.Source + ":" + f.Record.ID
		if f.Record.Source == "nvd" || f.Record.Source == "cve-program" {
			identity = "cve:" + f.Record.ID
		}
		// Descriptions and publication timestamps can be edited without changing
		// the action. Identity, affected ranges and exploitation drive alerts.
		var evidence []string
		for _, rec := range f.Evidence {
			var ranges []string
			for _, vr := range rec.Ranges {
				b, _ := json.Marshal(vr)
				ranges = append(ranges, string(b))
			}
			sort.Strings(ranges)
			b, _ := json.Marshal(ranges)
			evidence = append(evidence, rec.Source+":"+rec.Severity+":"+string(b))
		}
		sort.Strings(evidence)
		b, _ := json.Marshal(struct {
			ID        string
			Exploited bool
			Evidence  []string
		}{identity, f.Record.KnownExploited, evidence})
		keys = append(keys, string(b))
	}
	if len(keys) == 0 {
		return ""
	}
	sort.Strings(keys)
	b, _ := json.Marshal(keys)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func (e *Engine) notifySecurity(ctx context.Context, report DeviceSecurityReport) error {
	if report.Version == "" {
		return nil
	}
	settings, _, err := e.NotificationDeliverySettings(ctx)
	if err != nil {
		return err
	}
	if !settings.SecurityAlerts {
		return nil
	}
	destinations, err := e.NotificationAdapters.Destinations(settings)
	if err != nil {
		return err
	}
	dev, err := e.Store.GetDevice(ctx, report.DeviceID)
	if err != nil {
		return err
	}
	var failures []error
	for _, dest := range destinations {
		previous, stored, err := e.Store.SecurityDeliveryEvidence(ctx, report.DeviceID, dest.ID)
		if err != nil {
			failures = append(failures, err)
			continue
		}
		state := map[string]string{}
		if stored != "" {
			if err := json.Unmarshal([]byte(stored), &state); err != nil || state == nil {
				failures = append(failures, errors.New("stored Security delivery evidence is unreadable"))
				continue
			}
		} else if previous != "" {
			// Older deliveries did not retain identities. Absence cannot prove
			// recovery of that unidentified set after migration.
			state["legacy-unidentified"] = previous
		}
		for _, id := range report.Resolved {
			delete(state, id)
		}
		fresh := 0
		for _, finding := range report.Findings {
			if !finding.Fresh || finding.Applicability != securityfeed.Affected {
				continue
			}
			id := finding.Record.Source + ":" + finding.Record.ID
			if finding.Record.Source == "nvd" || finding.Record.Source == "cve-program" {
				id = "cve:" + finding.Record.ID
			}
			state[id] = securityFingerprint(DeviceSecurityReport{Findings: []SecurityFinding{finding}})
			fresh++
		}
		body, err := json.Marshal(state)
		if err != nil {
			failures = append(failures, err)
			continue
		}
		fp := ""
		if len(state) > 0 {
			sum := sha256.Sum256(body)
			fp = hex.EncodeToString(sum[:])
		}
		// Do not relabel a migrated legacy alert as a new affected finding.
		if stored == "" && previous != "" && fresh == 0 {
			continue
		}
		token := newOwnerID()
		claimed, err := e.Store.ClaimSecurityDelivery(ctx, report.DeviceID, dest.ID, fp, string(body), previous, token, time.Now())
		if err != nil {
			failures = append(failures, err)
			continue
		}
		if !claimed {
			continue
		}
		typ := "security_findings"
		if fp == "" {
			typ = "security_resolved"
		}
		eventKey := sha256.Sum256([]byte(fmt.Sprintf("%d:%s:%s", dev.ID, dest.ID, fp)))
		event := notify.Event{Type: typ, Device: dev.Name, DeviceID: dev.ID, At: report.CheckedAt, SecurityAffected: fresh, SecurityUnassessed: report.Unassessed, SecurityPending: len(state) - fresh, EventID: "security-" + hex.EncodeToString(eventKey[:])}
		nctx, cancel := context.WithTimeout(ctx, 45*time.Second)
		nerr := dest.Notifier.Notify(nctx, event)
		cancel()
		finish, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		ferr := e.Store.FinishSecurityDelivery(finish, dev.ID, dest.ID, token, nerr == nil)
		cancel()
		if ferr != nil {
			failures = append(failures, ferr)
		}
		if nerr != nil {
			failures = append(failures, errSecurityDeliveryRetry)
		}
	}
	return errors.Join(failures...)
}
