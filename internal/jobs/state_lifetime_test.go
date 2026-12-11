package jobs

import (
	"bytes"
	"context"
	"log/slog"
	"sync"
	"testing"
	"time"

	"github.com/BlackVS/gonetik/internal/domain"
)

type scheduledCallbackBlocker struct {
	entered chan struct{}
	release chan struct{}
	once    sync.Once
}

func (w *scheduledCallbackBlocker) Write(p []byte) (int, error) {
	if bytes.Contains(p, []byte("job fired")) {
		w.once.Do(func() { close(w.entered) })
		<-w.release
	}
	return len(p), nil
}

func TestEngineShutdownWaitsForScheduledCallbacks(t *testing.T) {
	e, st := testEngine(t, &fakeDialer{session: &fakeSession{}}, nil)
	if _, err := st.CreateJobDef(context.Background(), domain.JobDefinition{Name: "drain", Kind: domain.JobFacts, CronExpr: "@every 1s", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	w := &scheduledCallbackBlocker{entered: make(chan struct{}), release: make(chan struct{})}
	var once sync.Once
	unblock := func() { once.Do(func() { close(w.release) }) }
	defer unblock()
	e.Logger = slog.New(slog.NewTextHandler(w, nil))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- e.Run(ctx) }()
	select {
	case <-w.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("scheduled callback did not run")
	}
	cancel()
	select {
	case err := <-done:
		t.Fatalf("engine returned before scheduled callback: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	unblock()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("engine failed to drain callback")
	}
}
