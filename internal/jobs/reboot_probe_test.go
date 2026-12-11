package jobs

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/driver"
)

type persistentProbe struct {
	fakeSession
	reads int
}

func (p *persistentProbe) Facts(context.Context) (driver.Facts, error) {
	p.reads++
	if p.reads == 2 {
		return driver.Facts{}, errors.New("connection closed by reboot")
	}
	return driver.Facts{OSVersion: "7.25.1", Uptime: time.Hour}, nil
}

type probeDialer struct {
	probe persistentProbe
	dials int
}

func (d *probeDialer) Dial(context.Context, domain.Device) (driver.Session, error) {
	d.dials++
	if d.dials == 1 {
		return &d.probe, nil
	}
	return &fakeSession{version: "7.25.1", uptime: time.Second}, nil
}

func TestRebootWatchReusesSSHSession(t *testing.T) {
	dialer := &probeDialer{}
	e, _ := campaignTestEngine(t, dialer)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	facts, err := e.waitForReturn(ctx, domain.Device{}, time.Minute)
	if err != nil || facts.OSVersion != "7.25.1" || dialer.dials != 2 || dialer.probe.reads != 2 {
		t.Fatalf("facts=%+v err=%v dials=%d reads=%d", facts, err, dialer.dials, dialer.probe.reads)
	}
}
