package sqlite

import (
	"context"
	"testing"
	"time"
)

func TestFailedRunsWindowAndPaging(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	at := time.Now().UTC().Truncate(time.Second)
	for _, row := range []struct {
		state    string
		finished time.Time
	}{{"failed", at}, {"failed", at.Add(-25 * time.Hour)}, {"succeeded", at}, {"failed", at.Add(-time.Hour)}} {
		if _, err := s.db.Exec(`INSERT INTO job_runs(kind,state,queued_at,finished_at) VALUES('external_copy',?,?,?)`, row.state, at.Format(time.RFC3339), row.finished.Format(time.RFC3339)); err != nil {
			t.Fatal(err)
		}
	}
	runs, total, err := s.ListFailedRunsPage(ctx, 1, 0, at.Add(-24*time.Hour))
	if err != nil || total != 2 || len(runs) != 1 || runs[0].ID != 4 {
		t.Fatal(runs, total, err)
	}
	runs, total, err = s.ListFailedRunsPage(ctx, 1, 1, at.Add(-24*time.Hour))
	if err != nil || total != 2 || len(runs) != 1 || runs[0].ID != 1 {
		t.Fatal(runs, total, err)
	}
}
