// Package events is Gonetik's in-process event hub: the jobs engine
// publishes state transitions (runs, campaigns, change plans, device status,
// snapshots) and any number of subscribers — the SSE endpoint, later the web
// UI — receive them. Events are fire-and-forget notifications, not a durable
// log: consumers treat them as "something changed, refetch the truth", so a
// dropped event degrades to a slightly staler view, never to wrong data.
package events

import (
	"context"
	"sync"
	"time"
)

// Event types published by the engine. The set is part of the API contract
// (the SSE endpoint forwards Type verbatim as the event name).
const (
	TypeRunStarted     = "run.started"
	TypeRunFinished    = "run.finished"
	TypeCampaignState  = "campaign.state"
	TypeCampaignDevice = "campaign.device"
	TypeChangeState    = "change.state"
	TypeChangeDevice   = "change.device"
	TypeDeviceStatus   = "device.status"
	TypeSnapshot       = "snapshot.created"
	// TypeLagged is synthesized by the hub for a subscriber whose buffer
	// overflowed: events were dropped, refetch everything of interest.
	TypeLagged = "lagged"
)

// Event is one notification. Only Type and At are always set; the id fields
// identify the subject where applicable.
type Event struct {
	Type       string    `json:"type"`
	At         time.Time `json:"at"`
	DeviceID   int64     `json:"device_id,omitempty"`
	RunID      int64     `json:"run_id,omitempty"`
	CampaignID int64     `json:"campaign_id,omitempty"`
	PlanID     int64     `json:"plan_id,omitempty"`
	SnapshotID int64     `json:"snapshot_id,omitempty"`
	State      string    `json:"state,omitempty"`
	Detail     string    `json:"detail,omitempty"`
}

// subscriberBuffer bounds each subscriber's pending queue. A full buffer
// drops the event and marks the subscriber lagged rather than blocking the
// publisher — the engine must never stall on a slow SSE client.
const subscriberBuffer = 64

// Hub fans events out to subscribers. The zero value is not usable; New().
type Hub struct {
	mu     sync.Mutex
	nextID int
	subs   map[int]*subscriber
}

type subscriber struct {
	ch     chan Event
	lagged bool
}

// New returns an empty hub.
func New() *Hub {
	return &Hub{subs: map[int]*subscriber{}}
}

// Publish delivers e to every subscriber without blocking: a subscriber
// whose buffer is full loses the event and is marked lagged (it receives one
// synthetic TypeLagged event once it drains). Nil-safe so emission sites
// don't need a hub wired in tests.
func (h *Hub) Publish(e Event) {
	if h == nil {
		return
	}
	if e.At.IsZero() {
		e.At = time.Now().UTC()
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, sub := range h.subs {
		select {
		case sub.ch <- e:
			sub.lagged = false // room again: back to normal delivery
		default:
			if sub.lagged {
				continue // the pending marker already covers this gap
			}
			// Full: drop the oldest pending event to make room for a lagged
			// marker, so the subscriber learns it missed events as soon as it
			// drains — the marker subsumes everything dropped. The subscriber
			// only ever takes from the channel, so the freed slot cannot be
			// stolen before the marker lands.
			select {
			case <-sub.ch:
			default:
			}
			select {
			case sub.ch <- Event{Type: TypeLagged, At: e.At}:
			default:
			}
			sub.lagged = true
		}
	}
}

// Subscribe returns a channel of events, closed when ctx ends. The channel
// is buffered; a subscriber that stops draining loses events (see Publish),
// never blocks the hub.
func (h *Hub) Subscribe(ctx context.Context) <-chan Event {
	sub := &subscriber{ch: make(chan Event, subscriberBuffer)}
	h.mu.Lock()
	id := h.nextID
	h.nextID++
	h.subs[id] = sub
	h.mu.Unlock()

	go func() {
		<-ctx.Done()
		h.mu.Lock()
		delete(h.subs, id)
		h.mu.Unlock()
		close(sub.ch)
	}()
	return sub.ch
}
