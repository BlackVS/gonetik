package jobs

import (
	"context"
	"strings"
	"testing"

	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/driver"
)

// The driver refuses to switch a chain nobody asked to switch — but that fix
// is worthless if a CALLER supplies "stable" on the operator's behalf. The
// scheduled check is the sharpest case: it runs unattended across the whole
// fleet, so a default here quietly normalises every long-term router onto
// stable, night after night.
//
// This drives updateCheckTask itself rather than CheckDevice, because the
// default lived in the task. A first version of this test called CheckDevice
// directly and passed happily with the old default restored — testing the
// layer below the bug.
func TestScheduledCheckAsksForNoChannelOfItsOwn(t *testing.T) {
	fs := &fakeUpdaterSession{
		fakeSession: fakeSession{version: "6.49.21"},
		info:        driver.UpdateInfo{Installed: "6.49.21", Latest: "6.49.21"},
	}
	e, st := testEngine(t, &fakeDialer{session: fs}, &captureNotify{})
	ctx := context.Background()
	id, err := st.CreateDevice(ctx, domain.Device{Name: "r1", Address: "10.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}

	// A job definition that named no channel, which is what
	// `gonetik job add --kind update_check` stores.
	out, err := updateCheckTask(ctx, e, domain.JobRun{Kind: domain.JobUpdateCheck, DeviceID: id})
	if err != nil {
		t.Fatal(err)
	}
	// fakeUpdaterSession echoes the channel it was asked for straight back.
	if !strings.HasSuffix(out, "channel=") {
		t.Errorf("the scheduled check substituted a chain the operator never named (%q), which "+
			"switches every long-term router in the fleet, unattended", out)
	}
}

// A campaign reboots devices, so it must not invent a chain either — not in
// the CLI flag, and not when the row is stored.
func TestCampaignStoredWithNoChannelStaysEmpty(t *testing.T) {
	_, st := testEngine(t, &fakeDialer{}, nil)
	ctx := context.Background()
	id, err := st.CreateCampaign(ctx, domain.UpdateCampaign{Name: "rollout", TargetVersion: "6.49.21"})
	if err != nil {
		t.Fatal(err)
	}
	camp, err := st.GetCampaign(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if camp.Channel != "" {
		t.Errorf("a campaign that named no chain was stored as %q; every device in it would be "+
			"switched to that chain on the path that reboots them", camp.Channel)
	}
}
