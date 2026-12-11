package sqlite

import (
	"context"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestSecurityParserUpgradeRetryAndManualFloor(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	at := time.Now().UTC()
	claim := func(token string, when time.Time, parser int, manual, want bool) {
		t.Helper()
		ok, err := s.ClaimSecurityFeedParser(ctx, "cve-program", token, when, parser, manual)
		if err != nil || ok != want {
			t.Fatalf("%s: %v %v", token, ok, err)
		}
	}
	claim("old", at, 1, false, true)
	body := []byte(`{"format":1,"source":"cve-program","parser_version":1}`)
	if err = s.FinishSecurityFeed(ctx, "cve-program", "old", at, body, ""); err != nil {
		t.Fatal(err)
	}
	claim("manual-upgrade", at.Add(time.Second), 2, true, false)
	claim("upgrade", at.Add(time.Second), 2, false, true)
	claim("parallel", at.Add(2*time.Second), 2, true, false)
	if err = s.FinishSecurityFeed(ctx, "cve-program", "upgrade", at.Add(3*time.Second), nil, "Failed"); err != nil {
		t.Fatal(err)
	}
	claim("routine", at.Add(10*time.Second), 2, false, false)
	claim("double", at.Add(10*time.Second), 2, true, false)
	rows, _ := s.SecurityFeeds(ctx)
	if string(rows[0].Snapshot) != string(body) || rows[0].AttemptedParser != 2 {
		t.Fatal("failure lost previous cache or attempted generation")
	}
	claim("manual", at.Add(62*time.Second), 2, true, true)
	if err = s.FinishSecurityFeed(ctx, "cve-program", "manual", at.Add(63*time.Second), []byte(`{"parser_version":2}`), ""); err != nil {
		t.Fatal(err)
	}
	claim("routine", at.Add(time.Hour), 2, false, false)
	claim("routine", at.Add(7*time.Hour), 2, false, true)
}

func TestSecurityKEVSuccessfulParserSurvivesFailedUpgrade(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	at := time.Now()
	if ok, err := s.ClaimSecurityFeed(ctx, "cisa-kev", "legacy", at, false); err != nil || !ok {
		t.Fatal(err)
	}
	if err = s.FinishSecurityFeed(ctx, "cisa-kev", "legacy", at, []byte(`{"CVE-2026-10001":true}`), ""); err != nil {
		t.Fatal(err)
	}
	if ok, err := s.ClaimSecurityFeedParser(ctx, "cisa-kev", "upgrade", at.Add(time.Second), 1, false); err != nil || !ok {
		t.Fatal(err)
	}
	if err = s.FinishSecurityFeed(ctx, "cisa-kev", "upgrade", at, nil, "Failed"); err != nil {
		t.Fatal(err)
	}
	rows, err := s.SecurityFeeds(ctx)
	if err != nil || rows[0].ParsedParser != 0 || rows[0].AttemptedParser != 1 || len(rows[0].Snapshot) == 0 {
		t.Fatal("lost pending legacy parse", err)
	}
	if ok, err := s.ClaimSecurityFeedParser(ctx, "cisa-kev", "retry", at.Add(62*time.Second), 1, true); err != nil || !ok {
		t.Fatal(err)
	}
	if err = s.FinishSecurityFeed(ctx, "cisa-kev", "retry", at, []byte(`{}`), ""); err != nil {
		t.Fatal(err)
	}
	rows, err = s.SecurityFeeds(ctx)
	if err != nil || rows[0].ParsedParser != 1 {
		t.Fatal("successful parser not recorded", err)
	}
}

func TestSecurityRefreshAdmissionCoalesces(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	var wg sync.WaitGroup
	ids := make(chan int64, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			id, _, err := s.EnqueueSecurityRefresh(context.Background())
			if err != nil {
				t.Error(err)
			}
			ids <- id
		}()
	}
	wg.Wait()
	close(ids)
	var first int64
	for id := range ids {
		if first == 0 {
			first = id
		}
		if id != first || id == 0 {
			t.Fatal("duplicate manual admission")
		}
	}
	if _, err = s.db.Exec(`UPDATE job_runs SET state='succeeded' WHERE id=?`, first); err != nil {
		t.Fatal(err)
	}
	id, added, err := s.EnqueueSecurityRefresh(context.Background())
	if err != nil || added || id != first {
		t.Fatal("completed double click created another run")
	}
}

func TestSecurityRefreshAdmissionAcrossCompletion(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	for i := 0; i < 30; i++ {
		if _, err = s.db.Exec(`DELETE FROM job_runs WHERE kind='security_refresh'`); err != nil {
			t.Fatal(err)
		}
		id, _, err := s.EnqueueSecurityRefresh(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = s.db.Exec(`UPDATE job_runs SET state='running',queued_at=? WHERE id=?`, time.Now().Add(-2*time.Minute).UTC().Format(time.RFC3339), id); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() { _, err := s.db.Exec(`UPDATE job_runs SET state='succeeded' WHERE id=?`, id); done <- err }()
		got, _, err := s.EnqueueSecurityRefresh(ctx)
		finishErr := <-done
		if err != nil || finishErr != nil || got == 0 {
			t.Fatalf("invalid completion race receipt: %d %v %v", got, err, finishErr)
		}
		if _, err = s.RunByID(ctx, got); err != nil {
			t.Fatal(err)
		}
	}
}
