package sqlite

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/securityfeed"
)

func TestSecurityDecisionOptionalCommentMigration(t *testing.T) {
	db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "legacy.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, query := range []string{
		`CREATE TABLE devices(id INTEGER PRIMARY KEY, os_version TEXT)`,
		`INSERT INTO devices VALUES(1,'7.24.2')`,
	} {
		if _, err = db.Exec(query); err != nil {
			t.Fatal(err)
		}
	}
	old, _ := migrations.ReadFile("migrations/0051_security_decisions.sql")
	if _, err = db.Exec(string(old)); err != nil {
		t.Fatal(err)
	}
	if _, err = db.Exec(`INSERT INTO security_decisions(id,device_id,cve,version,version_epoch,evidence_digest,evidence_json,verdict,rationale,actor,created_at) VALUES(4,1,'CVE-2026-12345','7.24.2',0,'digest','proof','applicable','original comment','admin','time'),(99,1,'CVE-2026-99999','7.24.2',0,'digest','proof','applicable','removed','admin','time'); DELETE FROM security_decisions WHERE id=99`); err != nil {
		t.Fatal(err)
	}
	before := ""
	if err = db.QueryRow(`SELECT device_id||quote(evidence_json)||rationale||actor||created_at FROM security_decisions WHERE id=4`).Scan(&before); err != nil {
		t.Fatal(err)
	}
	body, _ := migrations.ReadFile("migrations/0052_optional_security_comment.sql")
	if _, err = db.Exec(string(body)); err != nil {
		t.Fatal(err)
	}
	after := ""
	if err = db.QueryRow(`SELECT device_id||quote(evidence_json)||rationale||actor||created_at FROM security_decisions WHERE id=4`).Scan(&after); err != nil || before != after {
		t.Fatal("history changed", before, after, err)
	}
	res, err := db.Exec(`INSERT INTO security_decisions(device_id,cve,version,version_epoch,evidence_digest,evidence_json,verdict,rationale,actor,created_at) VALUES(NULL,'CVE-2026-54321','7.24.2',0,'digest','proof','not_applicable','','admin','time')`)
	if err != nil {
		t.Fatal(err)
	}
	if id, _ := res.LastInsertId(); id <= 99 {
		t.Fatal("historical identifier reused", id)
	}
	if _, err = db.Exec(`UPDATE devices SET os_version='7.25' WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	var active, epoch int
	if err = db.QueryRow(`SELECT count(*) FROM security_decisions WHERE ended_at='' AND device_id IS NOT NULL`).Scan(&active); err != nil || active != 0 {
		t.Fatal("legacy version expiry lost", active, err)
	}
	if err = db.QueryRow(`SELECT count(*) FROM security_decisions WHERE ended_at='' AND device_id IS NULL`).Scan(&active); err != nil || active != 1 {
		t.Fatal("shared rule expired with router version", active, err)
	}
	if err = db.QueryRow(`SELECT security_version_epoch FROM devices WHERE id=1`).Scan(&epoch); err != nil || epoch != 1 {
		t.Fatal("version generation lost", epoch, err)
	}
}

func TestSharedDecisionRejectsLegacyRevocationAfterMigration(t *testing.T) {
	path := filepath.Join(t.TempDir(), "legacy.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err = db.Exec(`CREATE TABLE schema_migrations(version TEXT PRIMARY KEY,applied_at TEXT NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	files, _ := migrations.ReadDir("migrations")
	for _, file := range files {
		if file.Name() >= "0052" {
			continue
		}
		body, err := migrations.ReadFile("migrations/" + file.Name())
		if err != nil {
			t.Fatal(err)
		}
		if _, err = db.Exec(string(body)); err != nil {
			t.Fatal(err)
		}
		if _, err = db.Exec(`INSERT INTO schema_migrations VALUES(?,?)`, strings.TrimSuffix(file.Name(), ".sql"), now()); err != nil {
			t.Fatal(err)
		}
	}
	if _, err = db.Exec(`INSERT INTO devices(id,name,address,os_version,instance_id,created_at,updated_at) VALUES(1,'a','192.0.2.1','7.24.2','a','time','time'),(2,'b','192.0.2.2','7.24.2','b','time','time'); INSERT INTO security_decisions(device_id,cve,version,version_epoch,evidence_digest,evidence_json,verdict,rationale,actor,created_at) VALUES(2,'CVE-2026-12345','7.24.2',0,'legacy','proof','not_applicable','legacy comment','admin','time')`); err != nil {
		t.Fatal(err)
	}
	if err = db.Close(); err != nil {
		t.Fatal(err)
	}
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	rec := securityfeed.Record{Source: "nvd", ID: "CVE-2026-12345", ConditionsDigest: "fixture-conditions", ApplicabilityState: securityfeed.EvidenceDeclined}
	b, _ := json.Marshal(securityfeed.Snapshot{Format: 1, Source: "nvd", Records: []securityfeed.Record{rec}})
	if _, err = s.db.Exec(`INSERT INTO security_feed_state(source,snapshot) VALUES('nvd',?)`, b); err != nil {
		t.Fatal(err)
	}
	state, err := s.SecurityDecisionState(ctx, 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(state.Latest) != 0 {
		t.Fatal("legacy decision was promoted")
	}
	token := state.Token(rec.ID, []securityfeed.Record{rec})
	if err = s.RevokeSecurityDecision(ctx, 2, 1, "other-admin"); err != nil {
		t.Fatal(err)
	}
	if err = s.SaveSecurityDecision(ctx, 1, rec.ID, token, "not_applicable", "", "admin"); !errors.Is(err, ErrSecurityDecisionChanged) {
		t.Fatal("revoked legacy assessment was reapplied by stale shared form", err)
	}
	state, err = s.SecurityDecisionState(ctx, 1)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.SaveSecurityDecision(ctx, 1, rec.ID, state.Token(rec.ID, []securityfeed.Record{rec}), "not_applicable", "", "admin"); err != nil {
		t.Fatal("fresh confirmation refused", err)
	}
}

func TestSecurityDecisionParsedConditionsExpireBeforeDisplayTruncation(t *testing.T) {
	for _, large := range []bool{false, true} {
		t.Run(fmt.Sprint(large), func(t *testing.T) {
			s := openTest(t)
			ctx := context.Background()
			id, err := s.CreateDevice(ctx, domain.Device{Name: "router", Address: "192.0.2.1"})
			if err != nil {
				t.Fatal(err)
			}
			if err = s.UpdateDeviceFacts(ctx, id, domain.Device{OSVersion: "7.25.2"}); err != nil {
				t.Fatal(err)
			}
			platforms := []string{"arm64", "tile"}
			if large {
				platforms[1] = strings.Repeat("x", 20000)
			}
			parse := func() securityfeed.Record {
				t.Helper()
				p, _ := json.Marshal(platforms)
				doc := fmt.Sprintf(`{"dataType":"CVE_RECORD","dataVersion":"5.1","cveMetadata":{"cveId":"CVE-2026-12345","state":"PUBLISHED"},"containers":{"cna":{"affected":[{"vendor":"MikroTik","product":"RouterOS","defaultStatus":"unaffected","platforms":%s,"versions":[{"version":"7.0","lessThan":"8.0","versionType":"custom","status":"affected"}]}]}}}`, p)
				r, err := securityfeed.ParseCVE(strings.NewReader(doc), "CVE-2026-12345")
				if err != nil {
					t.Fatal(err)
				}
				return r
			}
			at := time.Now()
			publish := func(r securityfeed.Record) {
				t.Helper()
				at = at.Add(time.Minute)
				b, _ := json.Marshal(securityfeed.Snapshot{Format: 1, Source: "cve-program", ParserVersion: securityfeed.ParserVersion("cve-program"), Records: []securityfeed.Record{r}})
				ok, err := s.ClaimSecurityFeed(ctx, "cve-program", "seed", at, true)
				if err != nil || !ok {
					t.Fatal(ok, err)
				}
				if err = s.FinishSecurityFeed(ctx, "cve-program", "seed", at, b, ""); err != nil {
					t.Fatal(err)
				}
			}
			original := parse()
			publish(original)
			state, err := s.SecurityDecisionState(ctx, id)
			if err != nil {
				t.Fatal(err)
			}
			if err = s.SaveSecurityDecision(ctx, id, original.ID, state.Token(original.ID, []securityfeed.Record{original}), "not_applicable", "Reviewed complete vendor conditions", "admin"); err != nil {
				t.Fatal(err)
			}
			platforms[0], platforms[1] = platforms[1], platforms[0]
			reordered := parse()
			publish(reordered)
			state, _ = s.SecurityDecisionState(ctx, id)
			if state.Active(original.ID, []securityfeed.Record{reordered}) == nil {
				t.Fatal("equivalent platform reordering expired decision")
			}
			platforms = append(platforms, "new-router-platform")
			changed := parse()
			publish(changed)
			state, _ = s.SecurityDecisionState(ctx, id)
			if state.Active(original.ID, []securityfeed.Record{changed}) != nil || state.Latest[original.ID].EndedAt == "" {
				t.Fatal("changed full conditions did not expire")
			}
			if large && original.ConditionDetails != changed.ConditionDetails {
				t.Fatal("fixture did not reach identical truncated display")
			}
			proof, err := s.SecurityDecisionEvidence(ctx, id, state.Latest[original.ID].ID)
			if err != nil || !bytes.Contains(proof, []byte(original.ConditionsDigest)) {
				t.Fatal("reviewed fingerprint lost", err)
			}
		})
	}
}

func TestSecurityDecisionPendingMetadataSnapshot(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	id, err := s.CreateDevice(ctx, domain.Device{Name: "router", Address: "192.0.2.1"})
	if err != nil {
		t.Fatal(err)
	}
	if err = s.UpdateDeviceFacts(ctx, id, domain.Device{OSVersion: "7.25.2"}); err != nil {
		t.Fatal(err)
	}
	rec := securityfeed.Record{Source: "nvd", ID: "CVE-2026-12345", ConditionsDigest: "fixture-conditions", ApplicabilityState: securityfeed.EvidenceDeclined, Severity: "MEDIUM"}
	at := time.Now()
	publish := func() {
		t.Helper()
		at = at.Add(time.Minute)
		b, _ := json.Marshal(securityfeed.Snapshot{Format: 1, Source: "nvd", ParserVersion: securityfeed.ParserVersion("nvd"), Records: []securityfeed.Record{rec}})
		ok, err := s.ClaimSecurityFeed(ctx, "nvd", "seed", at, true)
		if err != nil || !ok {
			t.Fatal(ok, err)
		}
		if err = s.FinishSecurityFeed(ctx, "nvd", "seed", at, b, ""); err != nil {
			t.Fatal(err)
		}
	}
	publish()
	state, _ := s.SecurityDecisionState(ctx, id)
	token := state.Token(rec.ID, []securityfeed.Record{rec})
	rec.Severity = "HIGH"
	publish()
	if err = s.SaveSecurityDecision(ctx, id, rec.ID, token, "applicable", "reviewed MEDIUM", "admin"); !errors.Is(err, ErrSecurityDecisionChanged) {
		t.Fatal("unseen severity attributed to operator", err)
	}
	state, _ = s.SecurityDecisionState(ctx, id)
	if err = s.SaveSecurityDecision(ctx, id, rec.ID, state.Token(rec.ID, []securityfeed.Record{rec}), "applicable", "reviewed HIGH", "admin"); err != nil {
		t.Fatal(err)
	}
	rec.Severity = "LOW"
	publish()
	state, _ = s.SecurityDecisionState(ctx, id)
	if state.Active(rec.ID, []securityfeed.Record{rec}) == nil {
		t.Fatal("metadata expired existing decision")
	}
	body, err := s.SecurityDecisionEvidence(ctx, id, state.Latest[rec.ID].ID)
	if err != nil || !bytes.Contains(body, []byte(`"severity":"HIGH"`)) {
		t.Fatal("original reviewed metadata changed", string(body), err)
	}
}

func TestSecurityDecisionsLifecycle(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	id, err := s.CreateDevice(ctx, domain.Device{Name: "router", Address: "192.0.2.1"})
	if err != nil {
		t.Fatal(err)
	}
	if err = s.UpdateDeviceFacts(ctx, id, domain.Device{OSVersion: "7.25.2"}); err != nil {
		t.Fatal(err)
	}
	rec := securityfeed.Record{ConditionsDigest: "fixture-full-conditions", Source: "cve-program", ID: "CVE-2026-12345", ApplicabilityState: securityfeed.EvidenceDeclined, Description: "Conditions need manual inspection"}
	at := time.Now()
	publish := func() {
		t.Helper()
		at = at.Add(time.Minute)
		body, _ := json.Marshal(securityfeed.Snapshot{Format: 1, Source: rec.Source, ParserVersion: securityfeed.ParserVersion(rec.Source), FetchedAt: at, Records: []securityfeed.Record{rec}})
		ok, err := s.ClaimSecurityFeed(ctx, rec.Source, "test", at, true)
		if err != nil || !ok {
			t.Fatal(ok, err)
		}
		if err = s.FinishSecurityFeed(ctx, rec.Source, "test", at, body, ""); err != nil {
			t.Fatal(err)
		}
	}
	publish()
	state := func() SecurityDecisionState {
		t.Helper()
		v, err := s.SecurityDecisionState(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	token := func() string { return state().Token(rec.ID, []securityfeed.Record{rec}) }
	save := func(verdict string) {
		t.Helper()
		if err := s.SaveSecurityDecision(ctx, id, rec.ID, token(), verdict, "", "admin"); err != nil {
			t.Fatal(err)
		}
	}
	other, err := s.CreateDevice(ctx, domain.Device{Name: "other", Address: "192.0.2.2"})
	if err != nil {
		t.Fatal(err)
	}
	if err = s.UpdateDeviceFacts(ctx, other, domain.Device{OSVersion: "7.25.2"}); err != nil {
		t.Fatal(err)
	}
	if err = s.SaveSecurityDecision(ctx, other, rec.ID, token(), "applicable", "cross-device", "admin"); !errors.Is(err, ErrSecurityDecisionChanged) {
		t.Fatal("cross-device token accepted", err)
	}
	oldToken := token()
	otherState, err := s.SecurityDecisionState(ctx, other)
	if err != nil {
		t.Fatal(err)
	}
	otherToken := otherState.Token(rec.ID, []securityfeed.Record{rec})
	save("not_applicable")
	if d := state().Active(rec.ID, []securityfeed.Record{rec}); d == nil || d.Actor != "admin" {
		t.Fatal("missing active decision")
	}
	if err = s.SaveSecurityDecision(ctx, other, rec.ID, otherToken, "applicable", "", "admin"); !errors.Is(err, ErrSecurityDecisionChanged) {
		t.Fatal("stale form on another router replaced shared decision", err)
	}
	future, err := s.CreateDevice(ctx, domain.Device{Name: "future", Address: "192.0.2.3"})
	if err != nil {
		t.Fatal(err)
	}
	if err = s.UpdateDeviceFacts(ctx, future, domain.Device{OSVersion: "7.25.2"}); err != nil {
		t.Fatal(err)
	}
	for _, device := range []int64{other, future} {
		shared, err := s.SecurityDecisionState(ctx, device)
		if err != nil || shared.Active(rec.ID, []securityfeed.Record{rec}) == nil || shared.Latest[rec.ID].DeviceID != 0 || shared.Latest[rec.ID].Rationale != "" {
			t.Fatal("shared decision not inherited", device, err)
		}
		a, n, err := s.SecurityDecisionCounts(ctx, device)
		if err != nil || a != 0 || n != 1 {
			t.Fatal("shared counts", a, n, err)
		}
	}
	if err := s.SaveSecurityDecision(ctx, id, rec.ID, oldToken, "applicable", "stale", "admin"); !errors.Is(err, ErrSecurityDecisionChanged) {
		t.Fatal("stale form accepted", err)
	}
	rec.Modified = at
	rec.Title = "New title"
	rec.Severity = "HIGH"
	publish()
	if state().Active(rec.ID, []securityfeed.Record{rec}) == nil {
		t.Fatal("metadata-only refresh expired decision")
	}
	save("applicable")
	history, total, err := s.SecurityDecisionHistory(ctx, id, 25, 0)
	if err != nil || total != 2 || history[1].EndReason != "Replaced by a new decision" {
		t.Fatal(history, total, err)
	}

	if err = s.RevokeSecurityDecision(ctx, other, history[0].ID, "admin"); err != nil {
		t.Fatal(err)
	}
	if state().Active(rec.ID, []securityfeed.Record{rec}) != nil {
		t.Fatal("revoked decision active")
	}
	save("not_applicable")
	original := rec.Description
	rec.Description = "Changed conditions"
	publish()
	rec.Description = original
	publish()
	if state().Active(rec.ID, []securityfeed.Record{rec}) != nil {
		t.Fatal("evidence rollback revived decision")
	}
	save("not_applicable")
	oldToken = token()
	for _, v := range []string{"7.26", "7.25.2"} {
		if err = s.UpdateDeviceFacts(ctx, id, domain.Device{OSVersion: v}); err != nil {
			t.Fatal(err)
		}
		if v == "7.26" && state().Active(rec.ID, []securityfeed.Record{rec}) != nil {
			t.Fatal("rule applied to different version")
		}
	}
	if state().Active(rec.ID, []securityfeed.Record{rec}) == nil {
		t.Fatal("shared version rule was lost after router version changes")
	}
	if err = s.SaveSecurityDecision(ctx, id, rec.ID, oldToken, "applicable", "stale", "admin"); !errors.Is(err, ErrSecurityDecisionChanged) {
		t.Fatal("old version form accepted", err)
	}
	rec.ApplicabilityState = securityfeed.EvidenceSupported
	rec.ApplicabilityComplete = true
	rec.Ranges = []securityfeed.VersionRange{{StartIncluding: "7.0", EndExcluding: "8.0"}}
	publish()
	if err = s.SaveSecurityDecision(ctx, id, rec.ID, token(), "not_applicable", "hide affected", "admin"); !errors.Is(err, ErrSecurityDecisionChanged) {
		t.Fatal("supported affected overridden", err)
	}
	var audits int
	if err = s.db.QueryRow(`SELECT count(*) FROM audit_log WHERE action LIKE 'security.decision%'`).Scan(&audits); err != nil || audits != 5 {
		t.Fatal("audit count", audits, err)
	}
	if err = s.DeleteDevice(ctx, id); err != nil {
		t.Fatal(err)
	}
	remaining, total, err := s.SecurityDecisionHistory(ctx, future, 25, 0)
	if err != nil || total != 4 || len(remaining) != 4 {
		t.Fatal("shared history lost with originating router", total, err)
	}
}

func TestSecurityDecisionAuditFailureRollsBack(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	id, _ := s.CreateDevice(ctx, domain.Device{Name: "r", Address: "192.0.2.1"})
	s.UpdateDeviceFacts(ctx, id, domain.Device{OSVersion: "7.25.2"})
	rec := securityfeed.Record{ConditionsDigest: "fixture-full-conditions", Source: "nvd", ID: "CVE-2026-12345", ApplicabilityState: securityfeed.EvidenceDeclined}
	b, _ := json.Marshal(securityfeed.Snapshot{Format: 1, Source: "nvd", Records: []securityfeed.Record{rec}})
	if _, err := s.db.Exec(`INSERT INTO security_feed_state(source,snapshot) VALUES('nvd',?)`, b); err != nil {
		t.Fatal(err)
	}
	state, err := s.SecurityDecisionState(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.db.Exec(`CREATE TRIGGER deny_decision_audit BEFORE INSERT ON audit_log BEGIN SELECT RAISE(FAIL,'fixture audit failure'); END`); err != nil {
		t.Fatal(err)
	}
	if err = s.SaveSecurityDecision(ctx, id, rec.ID, state.Token(rec.ID, []securityfeed.Record{rec}), "applicable", "reviewed", "admin"); err == nil {
		t.Fatal("audit failure ignored")
	}
	_, total, err := s.SecurityDecisionHistory(ctx, id, 25, 0)
	if err != nil || total != 0 {
		t.Fatal("partial decision committed", total, err)
	}
}

func TestSecurityDecisionParsedEquivalentRefresh(t *testing.T) {
	for _, variant := range []string{"cve-program", "cve-versions", "cve-affected", "cve-modules", "cve-match-id", "cve-negate", "nvd", "nvd-configurations", "nvd-operator"} {
		t.Run(variant, func(t *testing.T) {
			source := variant
			if strings.HasPrefix(variant, "cve-") {
				source = "cve-program"
			}
			if strings.HasPrefix(variant, "nvd") {
				source = "nvd"
			}
			bound := "7.24.2"
			parse := func(changed bool) securityfeed.Record {
				t.Helper()
				if source == "cve-program" {
					extra := ""
					if changed {
						extra = `,"adp":[{"providerMetadata":{"shortName":"enrichment"},"metrics":[{"cvssV3_1":{"baseSeverity":"HIGH"}}]}]`
					}
					doc := `{"dataType":"CVE_RECORD","dataVersion":"5.1","cveMetadata":{"cveId":"CVE-2026-12345","state":"PUBLISHED"},"containers":{"cna":{"affected":[{"vendor":"MikroTik","product":"RouterOS","platforms":["arm64"],"defaultStatus":"unaffected","versions":[{"version":"7.0","lessThan":"8.0","versionType":"custom","status":"affected"}]}]}` + extra + `}}`
					if variant == "cve-versions" {
						a := `{"version":"7.0","lessThan":"7.23.4","versionType":"custom","status":"affected"}`
						b := `{"version":"7.24","lessThan":"7.24.2","versionType":"custom","status":"affected"}`
						b = strings.Replace(b, "7.24.2", bound, 1)
						if changed {
							a, b = b, a
						}
						doc = strings.Replace(doc, `{"version":"7.0","lessThan":"8.0","versionType":"custom","status":"affected"}`, a+`,`+b, 1)
					}
					if variant == "cve-affected" || variant == "cve-modules" {
						var raw map[string]any
						if err := json.Unmarshal([]byte(doc), &raw); err != nil {
							t.Fatal(err)
						}
						cna := raw["containers"].(map[string]any)["cna"].(map[string]any)
						first := cna["affected"].([]any)[0].(map[string]any)
						if variant == "cve-affected" {
							second := map[string]any{}
							for k, v := range first {
								second[k] = v
							}
							platform := "tile"
							if bound != "7.24.2" {
								platform = "mips"
							}
							second["platforms"] = []any{platform}
							items := []any{first, second}
							if changed {
								items[0], items[1] = items[1], items[0]
							}
							cna["affected"] = items
						} else {
							module := "ssh"
							if bound != "7.24.2" {
								module = "smb"
							}
							modules := []any{"btest", module}
							if changed {
								modules[0], modules[1] = modules[1], modules[0]
							}
							first["modules"] = modules
						}
						encoded, err := json.Marshal(raw)
						if err != nil {
							t.Fatal(err)
						}
						doc = string(encoded)
					}
					if variant == "cve-match-id" || variant == "cve-negate" {
						matchID := "abcdefff-1234-1234-1234-123456abcdef"
						if changed {
							matchID = strings.ToUpper(matchID)
						}
						cpe := `"cpeApplicability":[{"operator":"OR","nodes":[{"operator":"OR","cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:o:mikrotik:routeros:*:*:*:*:*:*:*:*","versionStartIncluding":"7.24","versionEndExcluding":"` + bound + `","matchCriteriaId":"` + matchID + `"}]}]}],`
						if variant == "cve-negate" && changed {
							flag := "false"
							if bound != "7.24.2" {
								flag = "true"
							}
							cpe = strings.Replace(cpe, `"versionEndExcluding":"`+bound+`"`, `"versionEndExcluding":"7.24.2"`, 1)
							cpe = strings.ReplaceAll(cpe, `"operator":"OR"`, `"operator":"OR","negate":`+flag)
						}
						doc = strings.Replace(doc, `"cna":{`, `"cna":{`+cpe, 1)
					}
					r, err := securityfeed.ParseCVE(strings.NewReader(doc), "CVE-2026-12345")
					if err != nil {
						t.Fatal(err)
					}
					return r
				}
				a := `{"vulnerable":true,"criteria":"cpe:2.3:o:mikrotik:routeros:*:*:*:*:*:arm64:*:*","versionStartIncluding":"7.0","versionEndExcluding":"8.0"}`
				b := strings.Replace(a, "arm64", "tile", 1)
				if changed {
					a, b = b, a
				}
				doc := `{"format":"NVD_CVE","version":"2.0","totalResults":1,"startIndex":0,"resultsPerPage":1,"vulnerabilities":[{"cve":{"id":"CVE-2026-12345","published":"2026-01-01T00:00:00Z","lastModified":"2026-01-01T00:00:00Z","configurations":[{"nodes":[{"operator":"OR","cpeMatch":[` + a + `,` + b + `]}]}]}}]}`
				if variant == "nvd-configurations" {
					doc = strings.Replace(doc, `"configurations":[{"nodes":[{"operator":"OR","cpeMatch":[`+a+`,`+b+`]}]}]`, `"configurations":[{"nodes":[{"operator":"OR","cpeMatch":[`+a+`]}]},{"nodes":[{"operator":"OR","cpeMatch":[`+b+`]}]}]`, 1)
				}
				if variant == "nvd-operator" && changed {
					doc = strings.Replace(doc, `"configurations":[{"nodes":`, `"configurations":[{"operator":"OR","nodes":`, 1)
				}
				p, err := securityfeed.ParseNVD(strings.NewReader(doc), time.Now())
				if err != nil {
					t.Fatal(err)
				}
				return p.Records[0]
			}
			s := openTest(t)
			ctx := context.Background()
			id, err := s.CreateDevice(ctx, domain.Device{Name: "router", Address: "192.0.2.1"})
			if err != nil {
				t.Fatal(err)
			}
			if err = s.UpdateDeviceFacts(ctx, id, domain.Device{OSVersion: "7.25.2"}); err != nil {
				t.Fatal(err)
			}
			at := time.Now()
			publish := func(r securityfeed.Record) {
				t.Helper()
				at = at.Add(time.Minute)
				b, _ := json.Marshal(securityfeed.Snapshot{Format: 1, Source: source, ParserVersion: securityfeed.ParserVersion(source), Records: []securityfeed.Record{r}})
				ok, err := s.ClaimSecurityFeed(ctx, source, "seed", at, true)
				if err != nil || !ok {
					t.Fatal(ok, err)
				}
				if err = s.FinishSecurityFeed(ctx, source, "seed", at, b, ""); err != nil {
					t.Fatal(err)
				}
			}
			before, after := parse(false), parse(true)
			publish(before)
			state, err := s.SecurityDecisionState(ctx, id)
			if err != nil {
				t.Fatal(err)
			}
			if err = s.SaveSecurityDecision(ctx, id, before.ID, state.Token(before.ID, []securityfeed.Record{before}), "not_applicable", "Reviewed conditions", "admin"); err != nil {
				t.Fatal(err)
			}
			publish(after)
			state, err = s.SecurityDecisionState(ctx, id)
			if err != nil {
				t.Fatal(err)
			}
			if state.Active(after.ID, []securityfeed.Record{after}) == nil {
				t.Fatal("equivalent parsed refresh expired decision")
			}
			if variant == "cve-versions" || variant == "cve-affected" || variant == "cve-modules" || variant == "cve-match-id" || variant == "cve-negate" {
				// A substantive condition change must still end the decision.
				bound = "7.24.3"
				after = parse(true)
				if before.ConditionsDigest == after.ConditionsDigest {
					t.Fatal("changed conditions fingerprint unchanged")
				}
				publish(after)
				state, err = s.SecurityDecisionState(ctx, id)
				if err != nil {
					t.Fatal(err)
				}
				if state.Active(after.ID, []securityfeed.Record{after}) != nil {
					t.Fatal("changed condition did not expire decision")
				}
			}
		})
	}
}
