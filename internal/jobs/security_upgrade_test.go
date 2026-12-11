package jobs

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/securityfeed"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSecurityFirstFailureAndSourceWriteFailureReceipts(t *testing.T) {
	for _, writeFailure := range []bool{false, true} {
		t.Run(map[bool]string{false: "first-download", true: "save-result"}[writeFailure], func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "test.db")
			st, err := sqlite.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer st.Close()
			e := New(st, nil, nil, slog.New(slog.DiscardHandler), 1)
			if writeFailure {
				db, err := sql.Open("sqlite", path)
				if err != nil {
					t.Fatal(err)
				}
				defer db.Close()
				if _, err = db.Exec(`CREATE TRIGGER fail_source BEFORE UPDATE ON security_feed_state WHEN NEW.source='mikrotik-security' AND NEW.lease_token='' BEGIN SELECT RAISE(FAIL,'fixture source write failure'); END`); err != nil {
					t.Fatal(err)
				}
			}
			client := securityfeed.Client{HTTP: &http.Client{Transport: securityTransport(func(r *http.Request) (*http.Response, error) {
				if !writeFailure {
					return nil, errors.New("fixture outage")
				}
				return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`<rss version="2.0"><channel><title>Fixture</title></channel></rss>`)), Request: r}, nil
			})}}
			receipt, err := e.refreshSecuritySourcesReceipt(context.Background(), true, client)
			if err == nil {
				t.Fatal("failure reported success")
			}
			if writeFailure {
				if !strings.Contains(receipt, "mikrotik-security: could not record the refresh result") || !strings.Contains(err.Error(), "mikrotik-security:") {
					t.Fatalf("missing source failure: %s %v", receipt, err)
				}
			} else if strings.Contains(receipt, "previous evidence retained") || strings.Count(receipt, "no new evidence saved") != 5 {
				t.Fatal(receipt)
			}
		})
	}
}

func TestSecurityReceiptSurvivesMissingCacheAndAssessmentWriteFailure(t *testing.T) {
	path := filepath.Join(t.TempDir(), "test.db")
	st, err := sqlite.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	e := New(st, nil, nil, slog.New(slog.DiscardHandler), 1)
	ctx := context.Background()
	at := time.Now()
	for _, source := range []string{"nvd", "cve-program", "cisa-kev", "mikrotik-security", "mikrotik-changelog"} {
		if ok, err := st.ClaimSecurityFeedParser(ctx, source, "seed", at, securityfeed.ParserVersion(source), false); err != nil || !ok {
			t.Fatal(err)
		}
		if err = st.FinishSecurityFeed(ctx, source, "seed", at, nil, "Fixture outage"); err != nil {
			t.Fatal(err)
		}
	}
	id, err := st.CreateDevice(ctx, domain.Device{Name: "fixture", Address: "unused"})
	if err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err = db.Exec(`CREATE TRIGGER fail_assessment BEFORE INSERT ON security_device_checks BEGIN SELECT RAISE(FAIL,'fixture write failure'); END`); err != nil {
		t.Fatal(err)
	}
	receipt, err := securityCheckTask(ctx, e, domain.JobRun{Kind: domain.JobSecurityCheck, DeviceID: id})
	if err == nil || !strings.Contains(err.Error(), "fixture write failure") || strings.Count(receipt, "no cached evidence available") != 5 || strings.Contains(receipt, "reused cache") {
		t.Fatalf("lost/misleading receipt: %s; %v", receipt, err)
	}
}

func TestSecurityRefreshWorkerRecordsReceiptWithoutDevice(t *testing.T) {
	e, st := testEngine(t, nil, nil)
	ctx := context.Background()
	at := time.Now()
	for _, source := range []string{"nvd", "cve-program", "cisa-kev", "mikrotik-security", "mikrotik-changelog"} {
		var value any = securityfeed.Snapshot{ParserVersion: securityfeed.ParserVersion(source), Format: 1, Source: source, FetchedAt: at}
		if source == "cisa-kev" {
			value = map[string]bool{}
		}
		body, _ := json.Marshal(value)
		if ok, err := st.ClaimSecurityFeedParser(ctx, source, "seed", at, securityfeed.ParserVersion(source), false); err != nil || !ok {
			t.Fatal(err)
		}
		if err := st.FinishSecurityFeed(ctx, source, "seed", at, body, ""); err != nil {
			t.Fatal(err)
		}
	}
	id, added, err := e.EnqueueSecurityRefresh(ctx)
	if err != nil || !added {
		t.Fatal(err)
	}
	runCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	done := make(chan error, 1)
	go func() { done <- e.Run(runCtx) }()
	defer func() { cancel(); <-done }()
	for runCtx.Err() == nil {
		run, err := st.RunByID(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		if run.State == domain.JobSucceeded {
			if run.DeviceID != 0 || run.Attempt != 1 || strings.Count(run.Output, "no download; reused cache") != 5 {
				t.Fatalf("bad receipt: %+v", run)
			}
			return
		}
		if run.State == domain.JobFailed {
			t.Fatalf("worker failed: %s", run.Error)
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("source refresh did not finish")
}

func TestSecurityUpgradeReprocessesRecentCache(t *testing.T) {
	for _, failed := range []bool{false, true} {
		t.Run(map[bool]string{false: "success", true: "failure"}[failed], func(t *testing.T) {
			e, st := testEngine(t, &fakeDialer{fails: true}, nil)
			ctx := context.Background()
			at := time.Now().Add(-2 * time.Minute)
			id, err := st.CreateDevice(ctx, domain.Device{Name: "fixture", Address: "unreachable"})
			if err != nil {
				t.Fatal(err)
			}
			if err = st.UpdateDeviceFacts(ctx, id, domain.Device{OSVersion: "7.24.2"}); err != nil {
				t.Fatal(err)
			}
			for _, source := range []string{"nvd", "cve-program", "cisa-kev", "mikrotik-security", "mikrotik-changelog"} {
				version := securityfeed.ParserVersion(source)
				if source == "cve-program" {
					version--
				}
				snapshot := securityfeed.Snapshot{ParserVersion: version, Format: 1, Source: source, FetchedAt: at}
				if source == "nvd" || source == "cve-program" {
					snapshot.Records = []securityfeed.Record{{Source: source, ID: "CVE-2026-86060", CVEReferences: []string{"CVE-2026-86060"}, ApplicabilityState: securityfeed.EvidenceDeclined}}
				}
				var value any = snapshot
				if source == "cisa-kev" {
					value = map[string]bool{}
				}
				body, _ := json.Marshal(value)
				ok, err := st.ClaimSecurityFeedParser(ctx, source, "seed", at, version, false)
				if err != nil || !ok {
					t.Fatal(err)
				}
				if err = st.FinishSecurityFeed(ctx, source, "seed", at, body, ""); err != nil {
					t.Fatal(err)
				}
			}
			fixture, err := os.ReadFile("../securityfeed/testdata/CVE-2026-86060.json")
			if err != nil {
				t.Fatal(err)
			}
			calls := 0
			c := securityfeed.Client{HTTP: &http.Client{Transport: securityTransport(func(r *http.Request) (*http.Response, error) {
				calls++
				if !strings.Contains(r.URL.Path, "CVE-2026-86060.json") {
					t.Errorf("unexpected fetch %s", r.URL.Path)
				}
				if failed {
					return nil, errors.New("fixture outage")
				}
				return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(string(fixture))), Request: r}, nil
			})}}
			receipt, err := e.refreshSecuritySourcesReceipt(ctx, false, c)
			if (err != nil) != failed || calls != 1 {
				t.Fatalf("refresh calls=%d err=%v", calls, err)
			}
			rows, _ := st.SecurityFeeds(ctx)
			for _, row := range rows {
				if row.Source == "cve-program" {
					var snapshot securityfeed.Snapshot
					_ = json.Unmarshal(row.Snapshot, &snapshot)
					if snapshot.NeedsApplicabilityRefresh() != failed {
						t.Fatal("wrong parser freshness")
					}
					if !failed && securityfeed.Match(snapshot.Records[0], "7.24.2") != securityfeed.NotAffected {
						t.Fatal("fixed release still affected")
					}
				}
			}
			again, err := e.refreshSecuritySourcesReceipt(ctx, false, c)
			if calls != 1 || (err != nil) != failed || !strings.Contains(again, "Next routine attempt:") {
				t.Fatalf("retry ignored cooldown: %s %v", again, err)
			}
			if failed && !strings.Contains(receipt, "Existing cache, if any, is unchanged") {
				t.Fatal(receipt)
			}
			report, err := e.DeviceSecurity(ctx, id)
			if err != nil {
				t.Fatal(err)
			}
			if failed && report.SourcesHealthy {
				t.Fatal("failed parser upgrade reported healthy")
			}
		})
	}
}
