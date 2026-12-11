package jobs

import (
	"context"
	"testing"
	"time"

	"github.com/BlackVS/gonetik/internal/domain"
)

// TestScheduleHotReload is a regression test for the v1 "definitions are read
// once at startup" limitation: a definition created (and later disabled)
// while the daemon is running must take effect without a restart, via the
// scheduler's periodic reconcile against the job_definitions table.
func TestScheduleHotReload(t *testing.T) {
	oldInterval := scheduleReloadInterval
	scheduleReloadInterval = 100 * time.Millisecond
	defer func() { scheduleReloadInterval = oldInterval }()

	fs := &fakeSession{export: exportV1, version: "7.23.1"}
	e, st := testEngine(t, &fakeDialer{session: fs}, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if _, err := st.CreateDevice(ctx, domain.Device{Name: "r1", Address: "x"}); err != nil {
		t.Fatal(err)
	}

	done := make(chan error, 1)
	go func() { done <- e.Run(ctx) }()

	// Created AFTER the daemon started — previously required a restart.
	defID, err := st.CreateJobDef(ctx, domain.JobDefinition{
		Name: "hot", Kind: domain.JobFacts, CronExpr: "@every 1s", Enabled: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	succeeded := func() int {
		runs, _ := st.ListRuns(ctx, 50)
		n := 0
		for _, r := range runs {
			if r.State == domain.JobSucceeded {
				n++
			}
		}
		return n
	}
	deadline := time.After(15 * time.Second)
	for succeeded() == 0 {
		select {
		case <-deadline:
			t.Fatal("job created at runtime never fired")
		case <-time.After(100 * time.Millisecond):
		}
	}

	// Disabling must also take effect without a restart: after the reconciler
	// catches up and in-flight work drains, no new runs appear.
	if err := st.SetJobDefEnabled(ctx, defID, false); err != nil {
		t.Fatal(err)
	}
	time.Sleep(1500 * time.Millisecond) // reconcile + drain
	before := succeeded()
	time.Sleep(2 * time.Second) // two would-be fire intervals
	if after := succeeded(); after != before {
		t.Fatalf("disabled job still firing: %d -> %d succeeded runs", before, after)
	}

	cancel()
	<-done
}
