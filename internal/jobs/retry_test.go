package jobs

import (
	"context"
	"testing"
	"time"

	"github.com/BlackVS/gonetik/internal/domain"
)

// TestTransientRunFailureRetriesWithBackoff drives a queue-dispatched run
// against a permanently-unreachable device: the run must be re-queued with
// backoff for transient (unreachable) errors and only go terminally failed
// after maxTaskAttempts total attempts.
func TestTransientRunFailureRetriesWithBackoff(t *testing.T) {
	oldBase := retryBackoffBase
	retryBackoffBase = 50 * time.Millisecond
	defer func() { retryBackoffBase = oldBase }()

	e, st := testEngine(t, &fakeDialer{fails: true}, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	devID, _ := st.CreateDevice(ctx, domain.Device{Name: "r1", Address: "x"})
	runID, _, err := st.EnqueueRun(ctx, domain.JobFacts, devID, 0)
	if err != nil {
		t.Fatal(err)
	}

	done := make(chan error, 1)
	go func() { done <- e.Run(ctx) }()

	deadline := time.After(30 * time.Second)
	var final domain.JobRun
	for {
		runs, _ := st.ListRuns(ctx, 5)
		if len(runs) == 1 && runs[0].State == domain.JobFailed {
			final = runs[0]
			break
		}
		select {
		case <-deadline:
			t.Fatalf("run never reached failed; runs: %+v", runs)
		case <-time.After(100 * time.Millisecond):
		}
	}
	cancel()
	<-done

	if final.ID != runID || final.Attempt != maxTaskAttempts {
		t.Fatalf("run %d failed after %d attempt(s), want %d", final.ID, final.Attempt, maxTaskAttempts)
	}
	if final.Error == "" {
		t.Fatal("terminal failure lost its error text")
	}
}
