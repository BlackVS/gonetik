package jobs

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/BlackVS/gonetik/internal/securityview"
	"sort"
	"time"

	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/securityfeed"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
)

type SecuritySourceStatus = securityview.SecuritySourceStatus

func securityCheckTask(ctx context.Context, e *Engine, run domain.JobRun) (string, error) {
	receipt, refreshErr := e.refreshSecuritySourcesReceipt(ctx, false, securityfeed.Client{})
	ctx, release, err := e.claimDeviceForOp(ctx, run.DeviceID)
	if err != nil {
		return receipt, err
	}
	defer release()
	report, err := e.DeviceSecurity(ctx, run.DeviceID)
	if err != nil {
		return receipt, err
	}
	// Store the observation summary, not a duplicate of every public feed body
	// for every router. The detail view evaluates the shared cached evidence.
	summary := report
	summary.Findings = nil
	summary.ReleaseNotes = nil
	summary.Resolved = nil
	body, err := json.Marshal(summary)
	if err != nil {
		return receipt, err
	}
	version := report.Version
	if !report.VersionKnown {
		version = ""
	}
	if err = e.Store.SaveSecurityCheck(ctx, run.DeviceID, version, report.CheckedAt, report.Affected, report.Unassessed, report.Conflicts, report.Declined, report.Unavailable, report.SourcesHealthy, body); err != nil {
		return receipt, err
	}
	output := fmt.Sprintf("%d affected; %d conflicting; %d declined applicability; %d unavailable records; %d contextual observations. Results are in Security.", report.Affected, report.Conflicts, report.Declined, report.Unavailable, report.Contextual)
	output += "\n" + receipt
	alertErr := e.notifySecurity(ctx, report)
	if !report.SourcesHealthy {
		return output, errors.Join(refreshErr, alertErr, errors.New("security source evidence is missing, stale or unavailable; supported findings remain visible"))
	}
	return output, errors.Join(refreshErr, alertErr)
}

type SecurityFinding = securityview.SecurityFinding

type DeviceSecurityReport securityview.DeviceSecurityReport

// RefreshSecuritySources performs explicit network work. Read-only result
// handlers never call it. Successful sources are retained independently so an
// outage cannot erase the last-known-good observation set.
func (e *Engine) RefreshSecuritySources(ctx context.Context, force bool) error {
	return e.refreshSecuritySources(ctx, force, securityfeed.Client{})
}

func (e *Engine) refreshSecuritySources(ctx context.Context, force bool, c securityfeed.Client) error {
	_, err := e.refreshSecuritySourcesReceipt(ctx, force, c)
	return err
}

func (e *Engine) refreshSecuritySourcesReceipt(ctx context.Context, force bool, c securityfeed.Client) (receipt string, resultErr error) {
	// One refresh owns the complete source sequence. Otherwise concurrent fleet
	// workers can fetch the CVE records before NVD discovery has finished.
	token := newOwnerID()
	for {
		claimed, err := e.Store.ClaimSecurityRefresh(ctx, token, time.Now())
		if err != nil {
			return receipt, err
		}
		if claimed {
			break
		}
		timer := time.NewTimer(250 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return receipt, ctx.Err()
		case <-timer.C:
		}
	}
	defer func() {
		finish, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		e.warnIfErr(e.Store.ReleaseSecurityRefresh(finish, token), "could not release security refresh lease")
	}()
	var failures []error
	for _, source := range []string{"mikrotik-security", "mikrotik-changelog", "nvd", "cisa-kev", "cve-program"} {
		if ctx.Err() != nil {
			return receipt, errors.Join(append(failures, ctx.Err())...)
		}
		token := newOwnerID()
		claimed, err := e.Store.ClaimSecurityFeedParser(ctx, source, token, time.Now(), securityfeed.ParserVersion(source), force)
		if err != nil {
			return receipt, err
		}
		if !claimed {
			rows, readErr := e.Store.SecurityFeeds(ctx)
			if readErr != nil {
				return receipt, readErr
			}
			for _, row := range rows {
				if row.Source != source {
					continue
				}
				at, _ := time.Parse(time.RFC3339Nano, row.AttemptedAt)
				interval := 6 * time.Hour
				if force {
					interval = time.Minute
				}
				cache := "no cached evidence available"
				if len(row.Snapshot) > 0 {
					cache = "reused cache from " + row.FetchedAt
				}
				receipt += fmt.Sprintf("%s: no download; %s. Next %s attempt: %s.\n", source, cache, map[bool]string{true: "manual", false: "routine"}[force], at.Add(interval).UTC().Format(time.RFC3339))
				var cached securityfeed.Snapshot
				pending := source == "cisa-kev" && row.ParsedParser < securityfeed.ParserVersion(source)
				if source != "cisa-kev" {
					pending = json.Unmarshal(row.Snapshot, &cached) == nil && cached.NeedsApplicabilityRefresh()
				}
				if row.LastError != "" || len(row.Snapshot) == 0 || pending {
					failures = append(failures, fmt.Errorf("%s: cached evidence still needs a successful refresh", source))
					receipt += source + ": previous failure or parser upgrade remains unresolved.\n"
				}
			}
			continue
		}
		var value any
		switch source {
		case "mikrotik-security":
			value, err = c.SecurityRSS(ctx)
		case "mikrotik-changelog":
			value, err = c.ChangelogRSS(ctx)
		case "nvd":
			value, err = c.NVD(ctx)
		case "cisa-kev":
			value, err = c.KEV(ctx)
		case "cve-program":
			var ids []string
			var cached []sqlite.SecurityFeedState
			cached, err = e.Store.SecurityFeeds(ctx)
			if err == nil {
				for _, row := range cached {
					if row.Source != "nvd" && row.Source != "mikrotik-security" && row.Source != "mikrotik-changelog" {
						continue
					}
					var snapshot securityfeed.Snapshot
					if len(row.Snapshot) > 0 && json.Unmarshal(row.Snapshot, &snapshot) == nil {
						for _, rec := range snapshot.Records {
							ids = append(ids, rec.CVEReferences...)
						}
					}
				}
				if len(ids) == 0 {
					err = errors.New("no CVE discovery evidence available")
				} else {
					value, err = c.CVEProgram(ctx, ids)
				}
			}
		}
		var body []byte
		if err == nil {
			body, err = json.Marshal(value)
		}
		failure := ""
		if err != nil {
			// Network errors can contain request details. Persist a fixed message;
			// the source identity and attempt time make the failure actionable.
			failure = "Refresh failed. Check internet access and source availability."
			failures = append(failures, fmt.Errorf("%s: refresh failed", source))
			body = nil
		}
		finish, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		finishErr := e.Store.FinishSecurityFeed(finish, source, token, time.Now(), body, failure)
		cancel()
		if finishErr == nil {
			if err != nil {
				receipt += source + ": refresh failed; no new evidence saved. Existing cache, if any, is unchanged.\n"
			} else {
				receipt += source + ": refreshed and parsed successfully.\n"
			}
		}
		if finishErr != nil {
			receipt += source + ": could not record the refresh result; no successful refresh confirmed.\n"
			failures = append(failures, fmt.Errorf("%s: could not record refresh result: %w", source, finishErr))
		}
	}
	return receipt, errors.Join(failures...)
}

// DeviceSecurity assesses cached public evidence only. No router is contacted.
// A version outside explicitly supported source ranges is not a general claim
// that the device is secure; unknown source evidence remains visible.
func (e *Engine) DeviceSecurity(ctx context.Context, id int64) (DeviceSecurityReport, error) {
	dev, err := e.Store.GetDevice(ctx, id)
	if err != nil {
		return DeviceSecurityReport{}, err
	}
	rows, err := e.Store.SecurityFeeds(ctx)
	if err != nil {
		return DeviceSecurityReport{}, err
	}
	decisions, err := e.Store.SecurityDecisionState(ctx, id)
	if err != nil {
		return DeviceSecurityReport{}, err
	}
	now := time.Now().UTC()
	out := DeviceSecurityReport{TriageVersion: sqlite.SecurityTriageVersion, EvidenceClassified: true, DeviceID: id, Version: dev.OSVersion, CheckedAt: now, InventoryCheckedAt: dev.LastSeen, SourcesHealthy: true, Context: e.securityContext(ctx, id)}
	out.VersionKnown = securityfeed.KnownVersion(dev.OSVersion)
	var records []securityfeed.Record
	known := map[string]bool{}
	seen := map[string]bool{}
	healthy := map[string]bool{}
	for _, row := range rows {
		seen[row.Source] = true
		fetched, parseErr := time.Parse(time.RFC3339Nano, row.FetchedAt)
		stale := parseErr != nil || now.Sub(fetched) > 24*time.Hour || fetched.After(now.Add(5*time.Minute))
		out.Sources = append(out.Sources, SecuritySourceStatus{Source: row.Source, FetchedAt: row.FetchedAt, AttemptedAt: row.AttemptedAt, Error: row.LastError, Stale: stale})
		if stale || row.LastError != "" {
			out.SourcesHealthy = false
		}
		healthy[row.Source] = !stale && row.LastError == "" && len(row.Snapshot) > 0
		if len(row.Snapshot) == 0 {
			continue
		}
		if row.Source == "cisa-kev" {
			if err = json.Unmarshal(row.Snapshot, &known); err != nil {
				return out, errors.New("stored exploitation catalog is unreadable")
			}
			continue
		}
		var snapshot securityfeed.Snapshot
		if err = json.Unmarshal(row.Snapshot, &snapshot); err != nil || snapshot.Format != 1 || snapshot.Source != row.Source {
			return out, errors.New("stored security source is unreadable")
		}
		if snapshot.NeedsApplicabilityRefresh() {
			out.SourcesHealthy = false
			healthy[row.Source] = false
			status := &out.Sources[len(out.Sources)-1]
			status.Stale = true
			if status.Error == "" {
				status.Error = securityfeed.ApplicabilityRefreshNotice
			}
		}
		if row.Source == "mikrotik-changelog" {
			out.ReleaseNotes = snapshot.Records
		} else {
			records = append(records, snapshot.Records...)
		}
	}
	for _, source := range []string{"mikrotik-security", "mikrotik-changelog", "nvd", "cisa-kev", "cve-program"} {
		if !seen[source] {
			out.SourcesHealthy = false
			out.Sources = append(out.Sources, SecuritySourceStatus{Source: source, Stale: true, Error: "Not refreshed yet."})
		}
	}
	groups := map[string][]securityfeed.Record{}
	for _, rec := range records {
		key := rec.Source + ":" + rec.ID
		if rec.Source == "nvd" || rec.Source == "cve-program" {
			key = "cve:" + rec.ID
		}
		groups[key] = append(groups[key], rec)
	}
	for identity, evidence := range groups {
		rec := evidence[0]
		// An ID in structured NVD data is an identity. A CVE mentioned in a
		// vendor paragraph may merely be a reference to another vulnerability.
		if rec.Source == "nvd" || rec.Source == "cve-program" {
			rec.KnownExploited = known[rec.ID]
		}
		verdict := securityfeed.MatchEvidence(evidence, dev.OSVersion)
		var freshEvidence []securityfeed.Record
		allFresh := true
		for _, record := range evidence {
			if healthy[record.Source] {
				freshEvidence = append(freshEvidence, record)
			} else {
				allFresh = false
			}
		}
		fresh := securityfeed.MatchEvidence(freshEvidence, dev.OSVersion) == securityfeed.Affected && verdict == securityfeed.Affected
		if verdict == securityfeed.Withdrawn || verdict == securityfeed.NotAffected {
			if allFresh && healthy["nvd"] && healthy["cve-program"] {
				out.Resolved = append(out.Resolved, identity)
			}
			continue
		}
		var fixes []securityfeed.FixedRelease
		for _, record := range evidence {
			fixes = append(fixes, securityfeed.SameTrainFixes(record, dev.OSVersion)...)
		}
		conflict := securityfeed.ConflictingEvidence(evidence, dev.OSVersion)
		declined, unavailable := false, false
		for _, record := range evidence {
			declined = declined || securityfeed.DeclinedApplicability(record, dev.OSVersion)
			unavailable = unavailable || record.EvidenceStatus() == securityfeed.EvidenceUnavailable
		}
		if declined && verdict == securityfeed.Unassessed && !conflict {
			out.Declined++
		}
		if unavailable && verdict == securityfeed.Unassessed {
			out.Unavailable++
		}
		if conflict {
			out.Conflicts++
		}
		var manual *sqlite.SecurityDecision
		var decisionToken string
		if securityfeed.DecisionEligible(dev.OSVersion, evidence) && decisions.Version == dev.OSVersion && decisions.InstanceID == dev.InstanceID && (rec.Source == "nvd" || rec.Source == "cve-program") {
			decisionToken = decisions.Token(rec.ID, evidence)
			manual = decisions.Active(rec.ID, evidence)
			if manual != nil {
				if manual.Verdict == "applicable" {
					out.ManualApplicable++
				} else {
					out.ManualNotApplicable++
				}
			}
		}
		out.Findings = append(out.Findings, SecurityFinding{DecisionToken: decisionToken, ManualDecision: manual, Unavailable: unavailable, Fresh: fresh, Conflict: conflict, Declined: declined, Record: rec, Applicability: verdict, Evidence: evidence, SameTrainFixes: fixes})
		if verdict == securityfeed.Affected {
			out.Affected++
		} else {
			out.Unassessed++
			if !conflict && !declined && !unavailable && out.VersionKnown {
				out.Contextual++
			}
		}
	}
	sort.Slice(out.Findings, func(i, j int) bool {
		a, b := out.Findings[i], out.Findings[j]
		if a.Applicability != b.Applicability {
			return a.Applicability == securityfeed.Affected
		}
		if a.Record.KnownExploited != b.Record.KnownExploited {
			return a.Record.KnownExploited
		}
		if !a.Record.Published.Equal(b.Record.Published) {
			return a.Record.Published.After(b.Record.Published)
		}
		return a.Record.Source+":"+a.Record.ID < b.Record.Source+":"+b.Record.ID
	})
	sort.Strings(out.Resolved)
	return out, nil
}
