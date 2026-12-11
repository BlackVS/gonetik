package jobs

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/driver"
)

// scriptedDialer flips from "down" to an up session after downFor dials, and
// counts dials — used to exercise waitForReturn's phases.
type scriptedDialer struct {
	dials   atomic.Int32
	downFor int32
	session driver.Session
}

func (d *scriptedDialer) Dial(ctx context.Context, _ domain.Device) (driver.Session, error) {
	n := d.dials.Add(1)
	if n <= d.downFor {
		return nil, context.DeadlineExceeded
	}
	return d.session, nil
}

func TestWaitForReturnRejectsPreRebootSession(t *testing.T) {
	// Device never drops and reports a long uptime (the pre-reboot session).
	// waitForReturn must not accept it, and must time out.
	e, _ := testEngine(t, &fakeDialer{session: &fakeSession{version: "7", uptime: 72 * time.Hour}}, nil)
	start := time.Now()
	_, err := e.waitForReturn(context.Background(), domain.Device{Name: "r1"}, 3*time.Second)
	if err == nil {
		t.Fatal("accepted a pre-reboot (high-uptime) session as a successful return")
	}
	if time.Since(start) < 3*time.Second {
		t.Fatal("returned before the timeout — did not keep waiting")
	}
}

func TestWaitForReturnAcceptsFreshBoot(t *testing.T) {
	// Device is down for the first couple of dials, then answers with a low
	// uptime (freshly rebooted). waitForReturn should accept it.
	sd := &scriptedDialer{downFor: 2, session: &fakeSession{version: "7", uptime: 20 * time.Second}}
	e, _ := testEngine(t, sd, nil)
	facts, err := e.waitForReturn(context.Background(), domain.Device{Name: "r1"}, 30*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if facts.OSVersion != "7" {
		t.Fatalf("facts: %+v", facts)
	}
}

func TestWaitForReturnAcceptsAfterObservedDrop(t *testing.T) {
	// Even with a high uptime, once we have observed the device drop, the next
	// successful connect is the rebooted device (uptime parsing may lag).
	sd := &scriptedDialer{downFor: 1, session: &fakeSession{version: "7", uptime: 100 * time.Hour}}
	e, _ := testEngine(t, sd, nil)
	facts, err := e.waitForReturn(context.Background(), domain.Device{Name: "r1"}, 30*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if facts.OSVersion != "7" {
		t.Fatalf("facts: %+v", facts)
	}
}
