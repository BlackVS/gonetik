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

type offlineFirmwareSession struct {
	fakeUpdaterSession
	facts driver.Facts
}

func (f *offlineFirmwareSession) Facts(context.Context) (driver.Facts, error) { return f.facts, nil }
func (f *offlineFirmwareSession) CheckUpdate(context.Context, string) (driver.UpdateInfo, error) {
	return driver.UpdateInfo{}, context.DeadlineExceeded
}

func TestUpdateCheckOfflineFirmware(t *testing.T) {
	fs := &offlineFirmwareSession{facts: driver.Facts{OSVersion: "7.25.3", FirmwareCurrent: "7.25.2", FirmwareUpgrade: "7.25.3"}}
	dial := &fakeDialer{session: fs}
	e, st := testEngine(t, dial, &captureNotify{})
	ctx := context.Background()
	id, err := st.CreateDevice(ctx, domain.Device{Name: "router", Address: "x"})
	if err != nil {
		t.Fatal(err)
	}
	if err = st.RecordDeviceUpdateCheck(ctx, id, "7.25.2", "7.25.2", "stable", "7.25.2", "7.25.2", false); err != nil {
		t.Fatal(err)
	}
	if _, err = updateCheckTask(ctx, e, domain.JobRun{Kind: domain.JobUpdateCheck, DeviceID: id}); err == nil {
		t.Fatal("package failure reported as success")
	}
	d, err := st.GetDevice(ctx, id)
	if err != nil || d.OSVersion != "7.25.3" || !d.UpdateCheckedAt.IsZero() || d.FirmwareAvailable != "7.25.3" {
		t.Fatal("did not refresh inventory after failed lookup")
	}
	fs.facts.FirmwareCurrent = "7.25.3"
	if _, err = e.RefreshFacts(ctx, d); err != nil {
		t.Fatal(err)
	}
	dial.fails = true
	if _, err = e.CheckAndRecordDevice(ctx, d, ""); err == nil {
		t.Fatal("expected dial failure")
	}
	d, err = st.GetDevice(ctx, id)
	if err != nil || d.FirmwareCurrent != "7.25.3" || d.FirmwareAvailable != "7.25.3" {
		t.Fatal("missing firmware-only change after unreachable check")
	}
}

func TestHistoricalFirmware(t *testing.T) {
	ctx := context.Background()
	fs := &offlineFirmwareSession{facts: driver.Facts{OSVersion: "7.25", Board: "CCR"}}
	e, st := testEngine(t, &fakeDialer{session: fs}, &captureNotify{})
	id, err := st.CreateDevice(ctx, domain.Device{Name: "router", Address: "x"})
	if err != nil {
		t.Fatal(err)
	}
	check := func(current, available, last string) domain.Device {
		t.Helper()
		d, err := st.GetDevice(ctx, id)
		if err != nil || d.FirmwareCurrent != current || d.FirmwareAvailable != available || d.FirmwareLastKnown != last {
			t.Fatalf("want %q/%q/%q got %q/%q/%q err %v", current, available, last, d.FirmwareCurrent, d.FirmwareAvailable, d.FirmwareLastKnown, err)
		}
		return d
	}
	record := func(current, target string, unsupported bool) {
		t.Helper()
		if err := e.recordUpdate(ctx, id, driver.UpdateInfo{Installed: "7.25", Latest: "7.26", Available: true, FirmwareCurrent: current, FirmwareUpgrade: target, FirmwareUnsupported: unsupported}); err != nil {
			t.Fatal(err)
		}
	}
	record("", "", false)
	check("", "", "")
	record("7.24", "7.25", false)
	d := check("7.24", "7.25", "")
	if _, err = e.CheckAndRecordDevice(ctx, d, ""); err == nil {
		t.Fatal("expected package error")
	}
	check("", "", "7.24")
	record("", "", false)
	if !check("", "", "7.24").UpdateAvailable {
		t.Fatal("lost independent RouterOS offer")
	}
	record("7.25", "", false)
	check("7.25", "", "")
	record("", "", true)
	check("", "", "")
	record("7.24", "7.25", false)
	record("", "", false)
	fs.facts.FirmwareUnsupported = true
	if _, err = e.RefreshFacts(ctx, d); err != nil {
		t.Fatal(err)
	}
	check("", "", "")
}
