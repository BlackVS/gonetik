package events

import (
	"context"
	"testing"
	"time"
)

func recv(t *testing.T, ch <-chan Event) Event {
	t.Helper()
	select {
	case e := <-ch:
		return e
	case <-time.After(2 * time.Second):
		t.Fatal("no event within 2s")
		return Event{}
	}
}

func TestPublishFanOut(t *testing.T) {
	h := New()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	a := h.Subscribe(ctx)
	b := h.Subscribe(ctx)

	h.Publish(Event{Type: TypeSnapshot, DeviceID: 7, SnapshotID: 42})
	for _, ch := range []<-chan Event{a, b} {
		e := recv(t, ch)
		if e.Type != TypeSnapshot || e.DeviceID != 7 || e.SnapshotID != 42 {
			t.Fatalf("event: %+v", e)
		}
		if e.At.IsZero() {
			t.Fatal("Publish must stamp At")
		}
	}
}

func TestSubscribeChannelClosesWithContext(t *testing.T) {
	h := New()
	ctx, cancel := context.WithCancel(context.Background())
	ch := h.Subscribe(ctx)
	cancel()
	select {
	case _, open := <-ch:
		if open {
			t.Fatal("expected a closed channel, got an event")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("channel not closed after context cancellation")
	}
	// Publishing after unsubscribe must not panic (send on closed channel).
	h.Publish(Event{Type: TypeRunStarted})
}

// TestSlowSubscriberLagsInsteadOfBlocking: a subscriber that stops draining
// must never block Publish; once it drains, it gets one synthetic lagged
// event telling it to refetch.
func TestSlowSubscriberLagsInsteadOfBlocking(t *testing.T) {
	h := New()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ch := h.Subscribe(ctx)

	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < subscriberBuffer+10; i++ { // overflow the buffer
			h.Publish(Event{Type: TypeRunStarted, RunID: int64(i)})
		}
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Publish blocked on a slow subscriber")
	}

	// Drain the buffered events; the overflow marker must follow.
	sawLagged := false
	for i := 0; i < subscriberBuffer+1; i++ {
		if e := recv(t, ch); e.Type == TypeLagged {
			sawLagged = true
			break
		}
	}
	if !sawLagged {
		t.Fatal("overflowed subscriber never received the lagged marker")
	}
}

// nil hub: emission sites must be safe without a wired hub.
func TestNilHubPublishIsNoOp(t *testing.T) {
	var h *Hub
	h.Publish(Event{Type: TypeRunStarted}) // must not panic
}
