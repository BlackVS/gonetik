package jobs

import (
	"context"
	"strings"
	"testing"

	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/driver"
)

// fakeUpdaterSession adds driver.Updater on top of the base fake session.
type fakeUpdaterSession struct {
	fakeSession
	info driver.UpdateInfo
}

func (f *fakeUpdaterSession) CheckUpdate(_ context.Context, channel string) (driver.UpdateInfo, error) {
	info := f.info
	info.Channel = channel
	return info, nil
}
func (f *fakeUpdaterSession) DownloadInstall(context.Context) error { return nil }
func (f *fakeUpdaterSession) UpgradeFirmware(context.Context) error { return nil }

func TestReadOnlyUpdateCheckPreservesSavedAvailability(t *testing.T) {
	fs := &fakeUpdaterSession{info: driver.UpdateInfo{Installed: "7.25", Latest: "7.25.1", Available: true}}
	e, st := testEngine(t, &fakeDialer{session: fs}, &captureNotify{})
	ctx := context.Background()
	id, err := st.CreateDevice(ctx, domain.Device{Name: "r1", Address: "x"})
	if err != nil {
		t.Fatal(err)
	}
	dev, err := st.GetDevice(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	result, err := e.CheckDevice(ctx, dev, "")
	if err != nil || !result.Available {
		t.Fatalf("result %+v %v", result, err)
	}
	stored, err := st.GetDevice(ctx, id)
	if err != nil || stored.LatestVersion != "" || !stored.UpdateCheckedAt.IsZero() {
		t.Fatalf("read-only check recorded availability: %+v %v", stored, err)
	}
}

func TestUpdateCheckTask(t *testing.T) {
	fs := &fakeUpdaterSession{
		fakeSession: fakeSession{version: "7.23.1"},
		info:        driver.UpdateInfo{Installed: "7.23.1", Latest: "7.24", Available: true},
	}
	cap := &captureNotify{}
	e, st := testEngine(t, &fakeDialer{session: fs}, cap)
	ctx := context.Background()
	id, _ := st.CreateDevice(ctx, domain.Device{Name: "r1", Address: "x"})

	run := domain.JobRun{Kind: domain.JobUpdateCheck, DeviceID: id}
	out, err := updateCheckTask(ctx, e, run)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "latest=7.24") || !strings.Contains(out, "available=true") {
		t.Fatalf("output: %q", out)
	}
	dev, _ := st.GetDevice(ctx, id)
	if dev.LatestVersion != "7.24" || !dev.UpdateAvailable || dev.UpdateCheckedAt.IsZero() {
		t.Fatalf("update status not stored: %+v", dev)
	}
	if len(cap.events) != 1 || cap.events[0].Type != "update_available" || cap.events[0].Version != "7.24" {
		t.Fatalf("notification: %+v", cap.events)
	}

	// Same version still available: no repeat notification.
	if _, err := updateCheckTask(ctx, e, run); err != nil {
		t.Fatal(err)
	}
	if len(cap.events) != 1 {
		t.Fatalf("re-notified for a known-available version: %+v", cap.events)
	}

	// A newer version replaces the offered one: notify again.
	fs.info.Latest = "7.25"
	if _, err := updateCheckTask(ctx, e, run); err != nil {
		t.Fatal(err)
	}
	if len(cap.events) != 2 || cap.events[1].Version != "7.25" {
		t.Fatalf("expected a second notification: %+v", cap.events)
	}

	// Update installed: availability clears, no notification.
	fs.info = driver.UpdateInfo{Installed: "7.25", Latest: "7.25", Available: false}
	if _, err := updateCheckTask(ctx, e, run); err != nil {
		t.Fatal(err)
	}
	dev, _ = st.GetDevice(ctx, id)
	if dev.UpdateAvailable || len(cap.events) != 2 {
		t.Fatalf("availability should clear silently: %+v events=%d", dev, len(cap.events))
	}
}
