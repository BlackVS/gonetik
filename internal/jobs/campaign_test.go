package jobs

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/BlackVS/gonetik/internal/blob"
	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/driver"
	"github.com/BlackVS/gonetik/internal/secret"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
)

// fakeCampaignSession implements the surfaces a campaign upgrade touches:
// Updater (check/install) plus the minimal BinaryBackuper for the pre-update
// backup.
type fakeCampaignSession struct {
	fakeSession
	installed       string
	firmwareCurrent string
	firmwareUpgrade string
	latest          string // the channel's current offer; empty = same as installed (no update)
	// deviceChain is what the device reports when no chain was requested,
	// mirroring the real driver. EMPTY MEANS "the device reported no chain",
	// which production reads as unreadable and the guard refuses — so a test
	// that wants the ordinary path must say `deviceChain: "stable"`.
	deviceChain string
	checkErr    error
	checks      int
	installs    int
	// onCheck runs when this device is checked, so a test can change the world
	// mid-rollout — an operator aborting from another process, a store going
	// away — at a point the campaign has actually reached.
	onCheck func()
}

func (f *fakeCampaignSession) CheckUpdate(_ context.Context, channel string) (driver.UpdateInfo, error) {
	f.checks++
	if f.onCheck != nil {
		f.onCheck()
	}
	if f.checkErr != nil {
		return driver.UpdateInfo{}, f.checkErr
	}
	latest := f.latest
	if latest == "" {
		latest = f.installed
	}
	return driver.UpdateInfo{Installed: f.installed, Latest: latest,
		FirmwareCurrent: f.firmwareCurrent, FirmwareUpgrade: f.firmwareUpgrade,
		Channel:   reportedChain(channel, f.deviceChain),
		Available: latest != f.installed}, nil
}

// reportedChain mirrors the real driver exactly: an empty request means
// "whatever the device is on", and whatever the device reports is passed
// through verbatim — including empty, which production reads as "could not be
// read". Never remap empty here: a test written as deviceChain: "" must get
// the unreadable path, not the happy one.
func reportedChain(requested, deviceChain string) string {
	if requested != "" {
		return requested
	}
	return deviceChain
}

func (f *fakeCampaignSession) DownloadInstall(context.Context) error { f.installs++; return nil }
func (f *fakeCampaignSession) UpgradeFirmware(context.Context) error { return nil }
func (f *fakeCampaignSession) SaveBackup(context.Context, string, string) error {
	return nil
}
func (f *fakeCampaignSession) PullFile(_ context.Context, _ string, w io.Writer) error {
	_, err := w.Write([]byte("fake-backup-bytes"))
	return err
}
func (f *fakeCampaignSession) PushFile(context.Context, io.Reader, string) error { return nil }
func (f *fakeCampaignSession) RemoveFile(context.Context, string) error          { return nil }
func (f *fakeCampaignSession) LoadBackup(context.Context, string, string) error  { return nil }

// namedDialer returns a per-device session, so devices can behave differently
// within one campaign.
type namedDialer struct{ sessions map[string]driver.Session }

func (d *namedDialer) Dial(_ context.Context, dev domain.Device) (driver.Session, error) {
	s, ok := d.sessions[dev.Name]
	if !ok {
		return nil, fmt.Errorf("no session for %s", dev.Name)
	}
	return s, nil
}

// campaignTestEngine builds an engine over a temporary store.
//
// Device NAMES are load-bearing in every campaign test here. PlanCampaign
// resolves its selector through ListDevices, which orders by name, and the
// selector's own order is discarded — so wave 0 is the alphabetically FIRST
// device, not the first one passed in. A rename can therefore move the canary
// silently, turning a later-wave test into a wave-0 one with nothing failing.
// Tests that depend on which device is the canary spell it into the names
// (a-canary, b-ahead).
//
// Order WITHIN a wave is different again: CampaignDevices sorts by wave then
// device_id, so it follows CreateDevice call order. A test that needs one
// device of a wave reached first depends on the order its fixtures are
// created, not on their names.
func campaignTestEngine(t *testing.T, d Dialer) (*Engine, *sqlite.Store) {
	t.Helper()
	e, st := testEngine(t, d, nil)
	box, err := secret.New(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	blobStore, err := blob.New(t.TempDir(), box)
	if err != nil {
		t.Fatal(err)
	}
	e.Box = box
	e.Blob = blobStore
	return e, st
}

func TestCampaignFreezeAndResume(t *testing.T) {
	const target = "7.24"
	// All three devices report the target as installed (the skip path), but
	// r2's first check fails — freezing the campaign mid-rollout.
	sessions := map[string]*fakeCampaignSession{
		"r1": {fakeSession: fakeSession{version: target}, installed: target},
		"r2": {fakeSession: fakeSession{version: target}, installed: target, latest: "7.25", firmwareCurrent: "7.23", firmwareUpgrade: target, checkErr: fmt.Errorf("boom")},
		"r3": {fakeSession: fakeSession{version: target}, installed: target},
	}
	dialer := &namedDialer{sessions: map[string]driver.Session{}}
	for n, s := range sessions {
		dialer.sessions[n] = s
	}
	e, st := campaignTestEngine(t, dialer)
	ctx := context.Background()

	var sel domain.TargetSelector
	for _, n := range []string{"r1", "r2", "r3"} {
		id, err := st.CreateDevice(ctx, domain.Device{Name: n, Address: "x"})
		if err != nil {
			t.Fatal(err)
		}
		sel.Devices = append(sel.Devices, id)
		if err := st.SetDeviceUpdateStatus(ctx, id, target, true); err != nil {
			t.Fatal(err)
		}
	}
	campID, err := e.PlanCampaign(ctx, domain.UpdateCampaign{
		Name: "c", TargetVersion: target, BatchSize: 1, SoakMinutes: 0,
	}, sel)
	if err != nil {
		t.Fatal(err)
	}

	// First run: r1 (canary) skips, r2 fails, campaign freezes, r3 untouched.
	if err := e.RunCampaign(ctx, campID); err == nil || !strings.Contains(err.Error(), "frozen") {
		t.Fatalf("expected freeze, got %v", err)
	}
	camp, _ := st.GetCampaign(ctx, campID)
	if camp.State != domain.CampaignPaused {
		t.Fatalf("state: %s", camp.State)
	}
	states := campaignStates(t, st, campID)
	if states["r1"] != domain.CDSkipped || states["r2"] != domain.CDFailed || states["r3"] != domain.CDPending {
		t.Fatalf("device states after freeze: %v", states)
	}

	// Resuming a non-paused campaign is refused.
	if err := e.ResumeCampaign(ctx, 99999); err == nil {
		t.Fatal("expected error for unknown campaign")
	}

	// Fix r2 and resume: continues from the failed wave, completes, and never
	// re-touches r1.
	sessions["r2"].checkErr = nil
	r1Checks := sessions["r1"].checks
	if err := e.ResumeCampaign(ctx, campID); err != nil {
		t.Fatal(err)
	}
	camp, _ = st.GetCampaign(ctx, campID)
	if camp.State != domain.CampaignDone {
		t.Fatalf("state after resume: %s", camp.State)
	}
	states = campaignStates(t, st, campID)
	if states["r2"] != domain.CDSkipped || states["r3"] != domain.CDSkipped {
		t.Fatalf("device states after resume: %v", states)
	}
	if sessions["r1"].checks != r1Checks {
		t.Fatalf("resume re-touched the already-finished canary (checks %d -> %d)", r1Checks, sessions["r1"].checks)
	}

	dev, err := st.DeviceByName(ctx, "r2")
	if err != nil || !dev.UpdateAvailable || dev.LatestVersion != "7.25" || dev.OSVersion != target || dev.FirmwareCurrent != "7.23" || dev.FirmwareAvailable != target {
		t.Fatalf("resumed campaign retained stale update availability: %+v %v", dev, err)
	}
	if sessions["r2"].installs != 0 {
		t.Fatal("resume reinstalled an existing target")
	}

	// A finished campaign can be neither aborted nor resumed.
	if err := e.AbortCampaign(ctx, campID); err == nil {
		t.Fatal("expected abort of a done campaign to fail")
	}
	if err := e.ResumeCampaign(ctx, campID); err == nil {
		t.Fatal("expected resume of a done campaign to fail")
	}
}

// TestCampaignRefusesDriftedChannel is a regression test: DownloadInstall
// installs whatever the channel offers *now*, and the channel moves
// independently of the plan. A channel that has drifted past the campaign's
// pinned target must fail the device before anything touches it — not reboot
// it onto the wrong version and then re-install it on every resume, forever.
func TestCampaignRefusesDriftedChannel(t *testing.T) {
	s := &fakeCampaignSession{fakeSession: fakeSession{version: "7.23"}, installed: "7.23", latest: "7.25"}
	e, st := campaignTestEngine(t, &namedDialer{sessions: map[string]driver.Session{"r1": s}})
	ctx := context.Background()

	id, err := st.CreateDevice(ctx, domain.Device{Name: "r1", Address: "x"})
	if err != nil {
		t.Fatal(err)
	}
	campID, err := e.PlanCampaign(ctx, domain.UpdateCampaign{
		Name: "c", TargetVersion: "7.24", BatchSize: 1,
	}, domain.TargetSelector{Devices: []int64{id}})
	if err != nil {
		t.Fatal(err)
	}

	if err := e.RunCampaign(ctx, campID); err == nil || !strings.Contains(err.Error(), "pins") {
		t.Fatalf("expected the channel-drift refusal, got %v", err)
	}
	if s.installs != 0 {
		t.Fatalf("DownloadInstall ran %d times — the device was rebooted onto a version the campaign never pinned", s.installs)
	}
	if states := campaignStates(t, st, campID); states["r1"] != domain.CDFailed {
		t.Fatalf("device states: %v", states)
	}
}

// TestCampaignRefusesWhenChannelOffersNothing: a device below its PINNED
// target whose channel reports no available update must fail cleanly, not run
// a blind DownloadInstall on whatever the device thinks is current.
func TestCampaignRefusesWhenChannelOffersNothing(t *testing.T) {
	s := &fakeCampaignSession{fakeSession: fakeSession{version: "7.23"}, installed: "7.23"}
	e, st := campaignTestEngine(t, &namedDialer{sessions: map[string]driver.Session{"r1": s}})
	ctx := context.Background()

	id, err := st.CreateDevice(ctx, domain.Device{Name: "r1", Address: "x"})
	if err != nil {
		t.Fatal(err)
	}
	campID, err := e.PlanCampaign(ctx, domain.UpdateCampaign{
		Name: "c", TargetVersion: "7.24", BatchSize: 1,
	}, domain.TargetSelector{Devices: []int64{id}})
	if err != nil {
		t.Fatal(err)
	}

	if err := e.RunCampaign(ctx, campID); err == nil || !strings.Contains(err.Error(), "cannot be reached") {
		t.Fatalf("expected the unreachable-target refusal, got %v", err)
	}
	if s.installs != 0 {
		t.Fatalf("DownloadInstall ran %d times despite the channel offering nothing", s.installs)
	}
}

// TestUnpinnedCampaignSkipsAlreadyCurrentDevice is a regression test: `campaign
// create` does not require --target ("upgrade the fleet to whatever the channel
// offers"), and for such a campaign a device the channel has nothing newer for
// is simply already current. Failing it froze the campaign on a device that
// needed nothing — and every resume re-checked and re-failed it, forever.
func TestUnpinnedCampaignSkipsAlreadyCurrentDevice(t *testing.T) {
	// No `latest`, so the chain offers nothing: the device is up to date.
	// deviceChain is explicit — left empty it would mean "the chain could not
	// be read", and this device would take the guard's path instead, making
	// the test silently about something other than its name.
	s := &fakeCampaignSession{fakeSession: fakeSession{version: "7.23"},
		installed: "7.23", deviceChain: "stable"}
	e, st := campaignTestEngine(t, &namedDialer{sessions: map[string]driver.Session{"r1": s}})
	ctx := context.Background()

	id, err := st.CreateDevice(ctx, domain.Device{Name: "r1", Address: "x"})
	if err != nil {
		t.Fatal(err)
	}
	campID, err := e.PlanCampaign(ctx, domain.UpdateCampaign{
		Name: "c", BatchSize: 1, // TargetVersion deliberately empty
	}, domain.TargetSelector{Devices: []int64{id}})
	if err != nil {
		t.Fatal(err)
	}

	if err := e.RunCampaign(ctx, campID); err != nil {
		t.Fatalf("an unpinned campaign froze on a device that is already current: %v", err)
	}
	if why := campaignDeviceError(t, st, campID, "r1"); !strings.Contains(why, "already current") {
		t.Errorf("this device needs nothing; the reason must say so rather than demanding operator "+
			"action: %s", why)
	}
	if s.installs != 0 {
		t.Fatalf("DownloadInstall ran %d times on a device with nothing to install", s.installs)
	}
	camp, err := st.GetCampaign(ctx, campID)
	if err != nil {
		t.Fatal(err)
	}
	if camp.State != domain.CampaignDone {
		t.Fatalf("campaign state = %q, want done", camp.State)
	}
	if states := campaignStates(t, st, campID); states["r1"] != domain.CDSkipped {
		t.Fatalf("device state = %q, want skipped (already current)", states["r1"])
	}
}

// TestCampaignInterruptFreezesResumable: cancelling a running campaign's
// context (a graceful server shutdown, an operator Ctrl-C) must freeze it
// into the resumable paused state at a safe point — not strand it in soak,
// where ResumeCampaign would refuse to pick it up.
func TestCampaignInterruptFreezesResumable(t *testing.T) {
	const target = "7.24"
	sessions := map[string]*fakeCampaignSession{
		"r1": {fakeSession: fakeSession{version: target}, installed: target},
		"r2": {fakeSession: fakeSession{version: target}, installed: target},
	}
	dialer := &namedDialer{sessions: map[string]driver.Session{}}
	for n, s := range sessions {
		dialer.sessions[n] = s
	}
	e, st := campaignTestEngine(t, dialer)
	ctx := context.Background()

	var sel domain.TargetSelector
	for _, n := range []string{"r1", "r2"} {
		id, err := st.CreateDevice(ctx, domain.Device{Name: n, Address: "x"})
		if err != nil {
			t.Fatal(err)
		}
		sel.Devices = append(sel.Devices, id)
	}
	campID, err := e.PlanCampaign(ctx, domain.UpdateCampaign{
		Name: "c", TargetVersion: target, BatchSize: 1, SoakMinutes: 30,
	}, sel)
	if err != nil {
		t.Fatal(err)
	}

	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	errc := make(chan error, 1)
	go func() { errc <- e.RunCampaign(runCtx, campID) }()

	// Wait for the run to reach the soak wait, then cancel — simulating a
	// shutdown arriving mid-soak (the soak is 30 minutes; only the
	// cancellation can end it within the test's lifetime).
	deadline := time.After(10 * time.Second)
	for {
		camp, err := st.GetCampaign(ctx, campID)
		if err != nil {
			t.Fatal(err)
		}
		if camp.State == domain.CampaignSoak {
			break
		}
		select {
		case <-deadline:
			t.Fatalf("campaign never reached soak (state %s)", camp.State)
		case <-time.After(10 * time.Millisecond):
		}
	}
	cancel()

	if err := <-errc; err == nil || !strings.Contains(err.Error(), "frozen") {
		t.Fatalf("expected the interrupted run to report a freeze, got %v", err)
	}
	camp, _ := st.GetCampaign(ctx, campID)
	if camp.State != domain.CampaignPaused {
		t.Fatalf("state after interrupt: %s (must be paused, i.e. resumable)", camp.State)
	}

	// A live-context resume re-checks canary health and completes the rollout.
	if err := e.ResumeCampaign(ctx, campID); err != nil {
		t.Fatal(err)
	}
	camp, _ = st.GetCampaign(ctx, campID)
	if camp.State != domain.CampaignDone {
		t.Fatalf("state after resume: %s", camp.State)
	}
}

// TestResumeReChecksCanaryHealth is a regression test: a campaign frozen by
// the post-soak canary health check has its canary devices at ok, so resume
// used to find wave 0 empty and roll straight on to the remaining waves —
// bypassing the very gate that froze the campaign. Resume must re-verify
// canary health first.
func TestResumeReChecksCanaryHealth(t *testing.T) {
	const target = "7.24"
	r1 := &fakeSession{version: target} // canary; health check only needs Facts
	r2 := &fakeCampaignSession{fakeSession: fakeSession{version: target}, installed: target}
	dialer := &namedDialer{sessions: map[string]driver.Session{"r1": r1, "r2": r2}}
	e, st := campaignTestEngine(t, dialer)
	ctx := context.Background()

	id1, _ := st.CreateDevice(ctx, domain.Device{Name: "r1", Address: "x"})
	id2, _ := st.CreateDevice(ctx, domain.Device{Name: "r2", Address: "x"})
	campID, err := e.PlanCampaign(ctx, domain.UpdateCampaign{
		Name: "c", TargetVersion: target, BatchSize: 1, SoakMinutes: 30,
	}, domain.TargetSelector{Devices: []int64{id1, id2}})
	if err != nil {
		t.Fatal(err)
	}

	// Simulate the frozen-after-soak state: the canary upgraded fine (ok),
	// then the post-soak health check failed and froze the campaign, leaving
	// wave 1 untouched.
	if err := st.SetCampaignDevice(ctx, campID, id1, domain.CDOK, target, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := st.SetCampaignState(ctx, campID, domain.CampaignPaused); err != nil {
		t.Fatal(err)
	}

	// Resume while the canary is unreachable: the health re-check must freeze
	// the campaign again without touching wave 1.
	delete(dialer.sessions, "r1")
	if err := e.ResumeCampaign(ctx, campID); err == nil || !strings.Contains(err.Error(), "canary health re-check") {
		t.Fatalf("expected a canary health re-check freeze, got %v", err)
	}
	camp, _ := st.GetCampaign(ctx, campID)
	if camp.State != domain.CampaignPaused {
		t.Fatalf("state: %s", camp.State)
	}
	if r2.checks != 0 {
		t.Fatalf("wave 1 was rolled out despite a failing canary (%d checks)", r2.checks)
	}

	// Canary healthy again: resume passes the gate and finishes the rollout.
	dialer.sessions["r1"] = r1
	if err := e.ResumeCampaign(ctx, campID); err != nil {
		t.Fatal(err)
	}
	camp, _ = st.GetCampaign(ctx, campID)
	if camp.State != domain.CampaignDone {
		t.Fatalf("state after healthy resume: %s", camp.State)
	}
	states := campaignStates(t, st, campID)
	if states["r2"] != domain.CDSkipped {
		t.Fatalf("wave 1 state: %v", states)
	}
}

func TestCampaignAbortStopsRun(t *testing.T) {
	const target = "7.24"
	s := &fakeCampaignSession{fakeSession: fakeSession{version: target}, installed: target}
	e, st := campaignTestEngine(t, &fakeDialer{session: s})
	ctx := context.Background()

	id, _ := st.CreateDevice(ctx, domain.Device{Name: "r1", Address: "x"})
	campID, err := e.PlanCampaign(ctx, domain.UpdateCampaign{
		Name: "c", TargetVersion: target, BatchSize: 1,
	}, domain.TargetSelector{Devices: []int64{id}})
	if err != nil {
		t.Fatal(err)
	}

	if err := e.AbortCampaign(ctx, campID); err != nil {
		t.Fatal(err)
	}
	camp, _ := st.GetCampaign(ctx, campID)
	if camp.State != domain.CampaignAborted {
		t.Fatalf("state: %s", camp.State)
	}
	// The runner refuses an aborted campaign, and the device is never touched.
	if err := e.RunCampaign(ctx, campID); err == nil {
		t.Fatal("expected run of an aborted campaign to fail")
	}
	if s.checks != 0 {
		t.Fatalf("aborted campaign touched a device (%d checks)", s.checks)
	}
	// Abort is sticky against the runner's own state writes.
	if _, err := st.SetCampaignState(ctx, campID, domain.CampaignRolling); err != nil {
		t.Fatal(err)
	}
	camp, _ = st.GetCampaign(ctx, campID)
	if camp.State != domain.CampaignAborted {
		t.Fatalf("abort was overwritten: %s", camp.State)
	}
}

// flakyDialer fails the next failNext dials — set by session actions that
// simulate a reboot — then succeeds again.
type flakyDialer struct {
	failNext int
	session  driver.Session
}

func (d *flakyDialer) Dial(context.Context, domain.Device) (driver.Session, error) {
	if d.failNext > 0 {
		d.failNext--
		return nil, context.DeadlineExceeded
	}
	return d.session, nil
}

// fakeFirmwareSession simulates a device needing a real OS install and then a
// firmware activation reboot.
type fakeFirmwareSession struct {
	denyReboot      bool
	permissionError error
	fakeCampaignSession
	dialer *flakyDialer
	target string
	// What the device reports after each way back from a reboot, when it is
	// not simply the build it installed: "" for a facts-parse regression, a
	// different build for an install that did not take or a return on the
	// other partition. nil leaves it on the installed build.
	versionAfterInstall  *string
	versionAfterFirmware *string
	firmwareCalls        int
	rebootCalls          int
	firmwareUnchanged    bool
	firmwareActive       bool
	rebootError          error
}

func (f *fakeFirmwareSession) RebootPermitted(context.Context) (bool, error) {
	return !f.denyReboot, f.permissionError
}

func (f *fakeFirmwareSession) FirmwareStatus(context.Context) (driver.FirmwareStatus, error) {
	current := "7.23"
	if f.firmwareActive {
		current = f.target
	}
	return driver.FirmwareStatus{Supported: true, Current: current, Available: f.target}, nil
}

func (f *fakeFirmwareSession) CheckUpdate(_ context.Context, channel string) (driver.UpdateInfo, error) {
	f.checks++
	// This override shadows fakeCampaignSession.CheckUpdate, so the hook has
	// to be honoured here too or a test that sets it silently gets nothing.
	if f.onCheck != nil {
		f.onCheck()
	}
	return driver.UpdateInfo{Installed: f.installed, Latest: f.target,
		Channel:   reportedChain(channel, f.deviceChain),
		Available: f.installed != f.target}, nil
}
func (f *fakeFirmwareSession) DownloadInstall(context.Context) error {
	f.installs++
	f.installed = f.target
	f.version = f.target // Facts now reports the new version
	if f.versionAfterInstall != nil {
		f.version = *f.versionAfterInstall
	}
	f.dialer.failNext = 1 // the install reboot drops the next probe
	return nil
}
func (f *fakeFirmwareSession) UpgradeFirmware(context.Context) error {
	f.firmwareCalls++
	return nil
}
func (f *fakeFirmwareSession) Reboot(context.Context) error {
	f.rebootCalls++
	if f.rebootError != nil {
		return f.rebootError
	}
	f.firmwareActive = !f.firmwareUnchanged
	if f.versionAfterFirmware != nil {
		f.version = *f.versionAfterFirmware
	}
	f.dialer.failNext = 1 // the activation reboot drops the next probe
	return nil
}

func TestCampaignUpgradeFirmware(t *testing.T) {
	const target = "7.24"
	fs := &fakeFirmwareSession{
		fakeCampaignSession: fakeCampaignSession{
			fakeSession: fakeSession{version: "7.23", uptime: 20 * time.Second},
			installed:   "7.23",
		},
		target: target,
	}
	dialer := &flakyDialer{session: fs}
	fs.dialer = dialer
	e, st := campaignTestEngine(t, dialer)
	ctx := context.Background()

	id, _ := st.CreateDevice(ctx, domain.Device{Name: "r1", Address: "x"})
	campID, err := e.PlanCampaign(ctx, domain.UpdateCampaign{
		Name: "c", TargetVersion: target, BatchSize: 1, UpgradeFirmware: true,
	}, domain.TargetSelector{Devices: []int64{id}})
	if err != nil {
		t.Fatal(err)
	}
	camp, _ := st.GetCampaign(ctx, campID)
	if !camp.UpgradeFirmware {
		t.Fatal("upgrade_firmware flag not persisted")
	}

	if err := e.RunCampaign(ctx, campID); err != nil {
		t.Fatal(err)
	}
	if fs.firmwareCalls != 1 || fs.rebootCalls != 1 {
		t.Fatalf("firmware=%d reboots=%d, want 1 and 1", fs.firmwareCalls, fs.rebootCalls)
	}
	states := campaignStates(t, st, campID)
	if states["r1"] != domain.CDOK {
		t.Fatalf("device state: %v", states)
	}
	camp, _ = st.GetCampaign(ctx, campID)
	if camp.State != domain.CampaignDone {
		t.Fatalf("campaign state: %s", camp.State)
	}
	dev, _ := st.GetDevice(ctx, id)
	if dev.OSVersion != target {
		t.Fatalf("device facts version: %s", dev.OSVersion)
	}
	// This session verifies the target via FirmwareStatus, but Facts omits
	// RouterBOARD. The verified value must survive as historical evidence.
	if dev.FirmwareLastKnown != target || dev.FirmwareCurrent != "" || dev.FirmwareAvailable != "" {
		t.Fatalf("unexpected post-verification evidence: %q %q %q", dev.FirmwareLastKnown, dev.FirmwareCurrent, dev.FirmwareAvailable)
	}
}

func campaignStates(t *testing.T, st *sqlite.Store, campID int64) map[string]domain.CampaignDeviceState {
	t.Helper()
	ctx := context.Background()
	cds, err := st.CampaignDevices(ctx, campID)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]domain.CampaignDeviceState{}
	for _, cd := range cds {
		dev, err := st.GetDevice(ctx, cd.DeviceID)
		if err != nil {
			t.Fatal(err)
		}
		out[dev.Name] = cd.State
	}
	return out
}

// An unpinned campaign says "install whatever this device's chain offers".
// Once the chain is the DEVICE's rather than one gonetik forces, that sentence
// silently includes `testing` and `development` — builds MikroTik says do not
// belong in production. A router left on testing after debugging would be
// upgraded to a pre-release and rebooted, unattended, by a fleet-wide campaign.
//
// Uses the rebooting fake so that a REGRESSION fails in milliseconds: with a
// fake that never reboots, removing the guard let the install proceed and the
// test only noticed after the 6-minute reconnect wait expired.
func TestUnpinnedCampaignWillNotInstallFromANonProductionChain(t *testing.T) {
	fs := &fakeFirmwareSession{
		fakeCampaignSession: fakeCampaignSession{
			fakeSession: fakeSession{version: "7.24.2", uptime: 20 * time.Second},
			installed:   "7.24.2", deviceChain: "testing",
		},
		target: "7.25beta3",
	}
	dialer := &flakyDialer{session: fs}
	fs.dialer = dialer
	e, st := campaignTestEngine(t, dialer)
	ctx := context.Background()

	id, _ := st.CreateDevice(ctx, domain.Device{Name: "r1", Address: "x"})
	campID, err := e.PlanCampaign(ctx, domain.UpdateCampaign{
		Name: "c", BatchSize: 1, // TargetVersion deliberately empty
	}, domain.TargetSelector{Devices: []int64{id}})
	if err != nil {
		t.Fatal(err)
	}

	if err := e.RunCampaign(ctx, campID); err != nil {
		t.Fatalf("skipping a device is not a campaign failure: %v", err)
	}
	if fs.installed != "7.24.2" {
		t.Fatalf("the device was upgraded to %q — a pre-release build installed and the router "+
			"rebooted by a campaign that pinned nothing", fs.installed)
	}
	if states := campaignStates(t, st, campID); states["r1"] != domain.CDSkipped {
		t.Fatalf("device states: %v — nothing is wrong with the device, so failing it would freeze the wave", states)
	}
	// The reason must name the chain. Collapsing the two branches into one
	// generic message used to leave the suite green.
	if why := campaignDeviceError(t, st, campID, "r1"); !strings.Contains(why, `"testing"`) {
		t.Errorf("the skip must say which chain it refused: %s", why)
	}
}

// A chain gonetik could not read is not a chain it may judge. It still
// declines to install blind, but it must say WHY accurately rather than
// claiming the device is on something it never reported.
func TestUnpinnedCampaignDeclinesWhenTheChainCouldNotBeRead(t *testing.T) {
	fs := &fakeFirmwareSession{
		fakeCampaignSession: fakeCampaignSession{
			fakeSession: fakeSession{version: "7.24.2", uptime: 20 * time.Second},
			installed:   "7.24.2", deviceChain: "", // the device reported no chain at all
		},
		target: "7.25",
	}
	dialer := &flakyDialer{session: fs}
	fs.dialer = dialer
	e, st := campaignTestEngine(t, dialer)
	ctx := context.Background()

	id, _ := st.CreateDevice(ctx, domain.Device{Name: "r1", Address: "x"})
	campID, err := e.PlanCampaign(ctx, domain.UpdateCampaign{
		Name: "c", BatchSize: 1,
	}, domain.TargetSelector{Devices: []int64{id}})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.RunCampaign(ctx, campID); err != nil {
		t.Fatal(err)
	}
	if fs.installed != "7.24.2" {
		t.Fatalf("installed %q from a chain that could not be read", fs.installed)
	}
	if states := campaignStates(t, st, campID); states["r1"] != domain.CDSkipped {
		t.Fatalf("device states: %v", states)
	}
	// An unreadable chain must NOT be reported as a chain the device is on —
	// that would assert a verdict the input does not establish.
	why := campaignDeviceError(t, st, campID, "r1")
	if !strings.Contains(why, "could not be read") {
		t.Errorf("the skip must say the chain was unreadable, not name one: %s", why)
	}
	if strings.Contains(why, `on the ""`) {
		t.Errorf("the message claims the device is on an empty-named chain: %s", why)
	}
}

// campaignDeviceError returns one device's recorded reason, which
// campaignStates discards.
func campaignDeviceError(t *testing.T, st *sqlite.Store, campID int64, name string) string {
	t.Helper()
	ctx := context.Background()
	dev, err := st.DeviceByName(ctx, name)
	if err != nil {
		t.Fatal(err)
	}
	cds, err := st.CampaignDevices(ctx, campID)
	if err != nil {
		t.Fatal(err)
	}
	for _, cd := range cds {
		if cd.DeviceID == dev.ID {
			return cd.Error
		}
	}
	t.Fatalf("device %s not in campaign %d", name, campID)
	return ""
}

// Pinning the version IS the operator's consent: they named the build, so the
// exact-match check already covers them and the chain is not gonetik's call.
func TestPinnedCampaignStillInstallsFromANonProductionChain(t *testing.T) {
	const target = "7.25beta3"
	fs := &fakeFirmwareSession{
		fakeCampaignSession: fakeCampaignSession{
			fakeSession: fakeSession{version: "7.24.2", uptime: 20 * time.Second},
			installed:   "7.24.2", deviceChain: "testing",
		},
		target: target,
	}
	dialer := &flakyDialer{session: fs}
	fs.dialer = dialer
	e, st := campaignTestEngine(t, dialer)
	ctx := context.Background()

	id, _ := st.CreateDevice(ctx, domain.Device{Name: "r1", Address: "x"})
	campID, err := e.PlanCampaign(ctx, domain.UpdateCampaign{
		Name: "c", TargetVersion: target, BatchSize: 1,
	}, domain.TargetSelector{Devices: []int64{id}})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.RunCampaign(ctx, campID); err != nil {
		t.Fatalf("the operator named this exact build, so the chain is not gonetik's call: %v", err)
	}
	if states := campaignStates(t, st, campID); states["r1"] != domain.CDOK {
		t.Fatalf("device states: %v — a pinned target must still install", states)
	}
}

// The guard must PERMIT as reliably as it blocks. Three tests proved it
// refuses; none proved it lets a production chain through — and inverting
// ProductionChain to `return false` killed the entire "upgrade the fleet"
// feature (every device skipped, every campaign a no-op) with all 22 packages
// green. A one-word typo in the chain table would have shipped it.
func TestUnpinnedCampaignInstallsFromAProductionChain(t *testing.T) {
	for _, chain := range []string{"stable", "long-term"} {
		t.Run(chain, func(t *testing.T) {
			const target = "7.24.2"
			fs := &fakeFirmwareSession{
				fakeCampaignSession: fakeCampaignSession{
					fakeSession: fakeSession{version: "7.23.1", uptime: 20 * time.Second},
					installed:   "7.23.1", deviceChain: chain,
				},
				target: target,
			}
			dialer := &flakyDialer{session: fs}
			fs.dialer = dialer
			e, st := campaignTestEngine(t, dialer)
			ctx := context.Background()

			id, _ := st.CreateDevice(ctx, domain.Device{Name: "r1", Address: "x"})
			campID, err := e.PlanCampaign(ctx, domain.UpdateCampaign{
				Name: "c", BatchSize: 1, // unpinned: whatever the chain offers
			}, domain.TargetSelector{Devices: []int64{id}})
			if err != nil {
				t.Fatal(err)
			}
			if err := e.RunCampaign(ctx, campID); err != nil {
				t.Fatalf("%s is a production chain and the campaign must roll: %v", chain, err)
			}
			if fs.installed != target {
				t.Errorf("nothing was installed from the %s chain — the guard is refusing what it "+
					"exists to allow, which makes every unattended campaign a no-op", chain)
			}
			if states := campaignStates(t, st, campID); states["r1"] != domain.CDOK {
				t.Errorf("device states: %v", states)
			}
		})
	}
}

// Naming a chain is consent, exactly like pinning a version. Without this the
// guard discarded the operator's choice while keeping its side effect: the
// campaign switched every router to `testing` and then installed nothing.
func TestCampaignWithAnExplicitChainInstallsFromIt(t *testing.T) {
	const target = "7.25beta3"
	fs := &fakeFirmwareSession{
		fakeCampaignSession: fakeCampaignSession{
			fakeSession: fakeSession{version: "7.24.2", uptime: 20 * time.Second},
			installed:   "7.24.2", deviceChain: "stable",
		},
		target: target,
	}
	dialer := &flakyDialer{session: fs}
	fs.dialer = dialer
	e, st := campaignTestEngine(t, dialer)
	ctx := context.Background()

	id, _ := st.CreateDevice(ctx, domain.Device{Name: "r1", Address: "x"})
	campID, err := e.PlanCampaign(ctx, domain.UpdateCampaign{
		Name: "c", Channel: "testing", BatchSize: 1, // chain named, version not
	}, domain.TargetSelector{Devices: []int64{id}})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.RunCampaign(ctx, campID); err != nil {
		t.Fatalf("the operator named the chain, so the campaign must roll: %v", err)
	}
	if fs.installed != target {
		t.Errorf("the operator asked for the testing chain and got nothing installed (%q)", fs.installed)
	}
}

// The canary group is exactly the population the chain guard exists for: the
// lab boxes someone leaves on `testing` after debugging. Wave 0 skips them, the
// health gate walks past skipped devices and returns nil having examined
// nothing - and every later wave then reboots production routers with no device
// anywhere having booted the build they are about to take.
//
// The canary proves a BUILD, not a blessing. Here it proves 7.24.2 (what it is
// sitting on); wave 1's chain offers 7.25.1, which no canary has ever run.
func TestCampaignWillNotInstallABuildNoCanaryProved(t *testing.T) {
	// On `testing` with an update waiting: the chain guard skips it, leaving it
	// sitting on - and therefore proving - 7.24.2.
	canary := &fakeFirmwareSession{
		fakeCampaignSession: fakeCampaignSession{
			fakeSession: fakeSession{version: "7.24.2", uptime: 20 * time.Second},
			installed:   "7.24.2", deviceChain: "testing",
		},
		target: "7.25beta3",
	}
	canaryDialer := &flakyDialer{session: canary}
	canary.dialer = canaryDialer
	// A REAL update pending, so a permissive regression actually reboots it.
	// Testing the guard against a device that needed nothing anyway proved
	// nothing: it would install nothing either way.
	//
	// Both fakes REBOOT (fakeFirmwareSession + flakyDialer). Every regression
	// here is a permissive one, and a fake that cannot come back from an
	// install turns a one-second assertion into waitForReturn's 6-minute
	// budget and then a package timeout, pointing the reader at the fixture
	// instead of at the guard.
	rest := &fakeFirmwareSession{
		fakeCampaignSession: fakeCampaignSession{
			fakeSession: fakeSession{version: "7.24.2", uptime: 20 * time.Second},
			installed:   "7.24.2", deviceChain: "stable",
		},
		target: "7.25.1",
	}
	restDialer := &flakyDialer{session: rest}
	rest.dialer = restDialer
	e, st := campaignTestEngine(t, &splitDialer{first: "canary", a: canaryDialer, b: restDialer})
	ctx := context.Background()

	c1, _ := st.CreateDevice(ctx, domain.Device{Name: "canary", Address: "x"})
	c2, _ := st.CreateDevice(ctx, domain.Device{Name: "prod", Address: "y"})
	campID, err := e.PlanCampaign(ctx, domain.UpdateCampaign{
		Name: "c", BatchSize: 1, // unpinned; "canary" becomes wave 0
	}, domain.TargetSelector{Devices: []int64{c1, c2}})
	if err != nil {
		t.Fatal(err)
	}

	if err := e.RunCampaign(ctx, campID); err != nil {
		t.Fatalf("skipping an unproven device is not a failure: %v", err)
	}
	if rest.installed != "7.24.2" {
		t.Errorf("wave 1 installed %s - a build no canary booted - and rebooted a production router", rest.installed)
	}
	if reason := campaignDeviceError(t, st, campID, "prod"); !strings.Contains(reason, "7.24.2") ||
		!strings.Contains(reason, "7.25.1") {
		t.Errorf("the skip must name both the proved build and the offered one, so an operator can "+
			"see WHY: %q", reason)
	}
}

// The other half: the gate must let the fleet through when the canary really
// did prove the build it is about to install, or nothing ships at all.
func TestCampaignInstallsTheBuildTheCanaryProved(t *testing.T) {
	canary := &fakeFirmwareSession{
		fakeCampaignSession: fakeCampaignSession{
			fakeSession: fakeSession{version: "7.24.2", uptime: 20 * time.Second},
			installed:   "7.23.1", latest: "7.24.2", deviceChain: "stable",
		},
		target: "7.24.2",
	}
	canaryDialer := &flakyDialer{session: canary}
	canary.dialer = canaryDialer
	// Same chain, same offer: the exact build wave 0 booted.
	rest := &fakeFirmwareSession{
		fakeCampaignSession: fakeCampaignSession{
			fakeSession: fakeSession{version: "7.24.2", uptime: 20 * time.Second},
			installed:   "7.23.1", latest: "7.24.2", deviceChain: "stable",
		},
		target: "7.24.2",
	}
	restDialer := &flakyDialer{session: rest}
	rest.dialer = restDialer
	e, st := campaignTestEngine(t, &splitDialer{first: "canary", a: canaryDialer, b: restDialer})
	ctx := context.Background()

	c1, _ := st.CreateDevice(ctx, domain.Device{Name: "canary", Address: "x"})
	c2, _ := st.CreateDevice(ctx, domain.Device{Name: "prod", Address: "y"})
	campID, err := e.PlanCampaign(ctx, domain.UpdateCampaign{
		Name: "c", BatchSize: 1,
	}, domain.TargetSelector{Devices: []int64{c1, c2}})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.RunCampaign(ctx, campID); err != nil {
		t.Fatalf("the canary proved 7.24.2 and wave 1 is offered 7.24.2: %v", err)
	}
	if states := campaignStates(t, st, campID); states["prod"] != domain.CDOK {
		t.Errorf("wave 1 state = %s, want %s - the gate refused the very build its canary proved, "+
			"which stops the fleet being patched at all", states["prod"], domain.CDOK)
	}
	if rest.installed != "7.24.2" {
		t.Errorf("wave 1 is still on %s: it never installed", rest.installed)
	}
}

// An unreadable CANARY must fail, not skip: CDSkipped is permanent
// (ResetFailedCampaignDevices retries only failures) and the evidence gate
// blocks on wave 0, so a skipped unreadable canary freezes the campaign on
// evidence no resume can improve.
//
// The assertion is the RESUME, so the test performs one.
func TestAnUnreadableCanaryFailsAndTheFreezeIsResumable(t *testing.T) {
	// Reboots: the permissive rewrite of the branch under test is "cannot read
	// the version, install what the chain offers", which reaches
	// DownloadInstall. On a fake that never returns, that costs waitForReturn's
	// 6-minute budget and the resume pays it twice.
	canary := &fakeFirmwareSession{
		fakeCampaignSession: fakeCampaignSession{
			fakeSession: fakeSession{version: "7.24.2", uptime: 20 * time.Second},
			installed:   "", deviceChain: "stable", // version unreadable
		},
		// Nothing on offer either, so this reaches the !Available branch that
		// the unreadable-version guard lives in.
		target: "",
	}
	canaryDialer := &flakyDialer{session: canary}
	canary.dialer = canaryDialer
	rest := &fakeCampaignSession{
		fakeSession: fakeSession{version: "7.24.2"},
		installed:   "7.24.2", deviceChain: "stable", // already current: cheap either way
	}
	e, st := campaignTestEngine(t, &splitDialer{first: "canary", a: canaryDialer,
		b: &namedDialer{sessions: map[string]driver.Session{"prod": rest}}})
	ctx := context.Background()

	c1, _ := st.CreateDevice(ctx, domain.Device{Name: "canary", Address: "x"})
	c2, _ := st.CreateDevice(ctx, domain.Device{Name: "prod", Address: "y"})
	campID, err := e.PlanCampaign(ctx, domain.UpdateCampaign{
		Name: "c", BatchSize: 1,
	}, domain.TargetSelector{Devices: []int64{c1, c2}})
	if err != nil {
		t.Fatal(err)
	}

	if err := e.RunCampaign(ctx, campID); err == nil {
		t.Fatal("a canary gonetik could not read must stop the campaign, not pass as already current")
	}
	if got := campaignStates(t, st, campID)["canary"]; got != domain.CDFailed {
		t.Fatalf("canary state = %s, want %s: a skipped row is never retried, so a skip here strands "+
			"the campaign forever", got, domain.CDFailed)
	}
	if rest.checks != 0 {
		t.Error("wave 1 ran despite a canary that proved nothing")
	}
	before := canary.checks

	// The operator fixed the device, exactly as the freeze message says to.
	canary.installed = "7.24.2"
	canary.target = "7.24.2" // and so it is current: nothing to install
	if err := e.ResumeCampaign(ctx, campID); err != nil {
		t.Fatalf("resume: %v", err)
	}
	if canary.checks == before {
		t.Error("the resume never re-contacted the canary, so the freeze could never clear")
	}
	if camp, _ := st.GetCampaign(ctx, campID); camp.State != domain.CampaignDone {
		t.Errorf("campaign state %s, want done: the freeze did not clear once the device was readable",
			camp.State)
	}
}

// "Could not read the version" does not depend on what the chain claims to
// offer.
//
// The fixture is a device whose chain reports an update while its installed
// version is unreadable. With the rule nested inside `!info.Available` such a
// device walked straight past it, reached the chain guard, and was skipped: a
// permanent row, proving nothing, that the evidence gate then rejected with a
// freeze no resume could clear. As a canary it must FAIL, which a resume
// retries.
func TestAnUnreadableCanaryFailsEvenWhenTheChainOffersAnUpdate(t *testing.T) {
	// Reboots: the permissive regression here is "cannot read it, install what
	// the chain offers", which reaches DownloadInstall. On a fake that never
	// comes back that costs waitForReturn's 6-minute budget and reports the
	// fixture instead of the bug.
	canary := &fakeFirmwareSession{
		fakeCampaignSession: fakeCampaignSession{
			fakeSession: fakeSession{version: "7.24.2", uptime: 20 * time.Second},
			installed:   "", deviceChain: "stable",
		},
		target: "7.25.1", // an update IS on offer
	}
	canaryDialer := &flakyDialer{session: canary}
	canary.dialer = canaryDialer
	rest := &fakeFirmwareSession{
		fakeCampaignSession: fakeCampaignSession{
			fakeSession: fakeSession{version: "7.24.2", uptime: 20 * time.Second},
			installed:   "7.24.2", deviceChain: "stable",
		},
		target: "7.25.1",
	}
	restDialer := &flakyDialer{session: rest}
	rest.dialer = restDialer
	e, st := campaignTestEngine(t, &splitDialer{first: "canary", a: canaryDialer, b: restDialer})
	ctx := context.Background()

	c1, _ := st.CreateDevice(ctx, domain.Device{Name: "canary", Address: "x"})
	c2, _ := st.CreateDevice(ctx, domain.Device{Name: "prod", Address: "y"})
	campID, err := e.PlanCampaign(ctx, domain.UpdateCampaign{
		Name: "c", BatchSize: 1,
	}, domain.TargetSelector{Devices: []int64{c1, c2}})
	if err != nil {
		t.Fatal(err)
	}

	err = e.RunCampaign(ctx, campID)
	if err == nil {
		t.Fatal("gonetik could not read the canary, so it must not roll the fleet")
	}
	if !strings.Contains(err.Error(), "no installed version") {
		t.Errorf("froze for the wrong reason — the chain guard or the evidence gate caught this "+
			"instead of the unread rule: %v", err)
	}
	if got := campaignStates(t, st, campID)["canary"]; got != domain.CDFailed {
		t.Errorf("canary state = %s, want %s: skipped is permanent, so the freeze could never clear",
			got, domain.CDFailed)
	}
	if rest.installed != "7.24.2" {
		t.Errorf("wave 1 installed %s behind a canary nobody could read", rest.installed)
	}

	// The freeze clears once the device can be read: it is a FAILURE, so the
	// resume retries it — a skip never would. The canary is left consistently
	// on the build it now reports, the way a real device would be.
	canary.installed = "7.24.2"
	canary.version = "7.24.2"
	canary.target = "7.25.1"
	if err := e.ResumeCampaign(ctx, campID); err != nil {
		t.Fatalf("resume after fixing the device: %v", err)
	}
	if got := campaignStates(t, st, campID)["canary"]; got != domain.CDOK {
		t.Errorf("canary state = %s, want %s: the resume must have retried and upgraded it", got, domain.CDOK)
	}
	// `done` alone cannot tell wave 1 installing from wave 1 being skipped.
	if rest.installed != "7.25.1" {
		t.Errorf("wave 1 is on %s: the resume reached done without rolling the fleet", rest.installed)
	}
	if camp, _ := st.GetCampaign(ctx, campID); camp.State != domain.CampaignDone {
		t.Errorf("campaign state %s, want done", camp.State)
	}
}

// The per-device check is only half the protection. Once wave 0 has finished,
// a resume takes the "wave finished earlier" branch: its todo list is empty, so
// nothing re-derives what the canaries proved, and healthCheckWave walks past
// skipped devices and returns nil having examined nothing. Unless the resume
// path recomputes the evidence too, a campaign frozen for any reason comes back
// with no proof in hand and installs whatever each device is offered.
//
// The freeze here is an unrelated one (wave 1 was unreachable) precisely so the
// test turns on the RESUME reading the evidence, not on the first run.
func TestResumeDoesNotBypassTheCanaryEvidenceGate(t *testing.T) {
	// Both fakes REBOOT: every regression here is permissive, and a fake that
	// cannot return from an install turns a one-second assertion into a
	// 6-minute waitForReturn and then a package timeout.
	canary := &fakeFirmwareSession{
		fakeCampaignSession: fakeCampaignSession{
			fakeSession: fakeSession{version: "7.24.2", uptime: 20 * time.Second},
			installed:   "7.24.2", deviceChain: "testing",
		},
		target: "7.25beta3",
	}
	canaryDialer := &flakyDialer{session: canary}
	canary.dialer = canaryDialer
	// Offered a build no canary has booted - but not before it has frozen the
	// campaign once by being unreachable.
	rest := &fakeFirmwareSession{
		fakeCampaignSession: fakeCampaignSession{
			fakeSession: fakeSession{version: "7.24.2", uptime: 20 * time.Second},
			installed:   "7.24.2", deviceChain: "stable",
		},
		target: "7.25.1",
	}
	restDialer := &flakyDialer{session: rest, failNext: 1}
	rest.dialer = restDialer
	e, st := campaignTestEngine(t, &splitDialer{first: "canary", a: canaryDialer, b: restDialer})
	ctx := context.Background()

	c1, _ := st.CreateDevice(ctx, domain.Device{Name: "canary", Address: "x"})
	c2, _ := st.CreateDevice(ctx, domain.Device{Name: "prod", Address: "y"})
	campID, err := e.PlanCampaign(ctx, domain.UpdateCampaign{
		Name: "c", BatchSize: 1,
	}, domain.TargetSelector{Devices: []int64{c1, c2}})
	if err != nil {
		t.Fatal(err)
	}

	if err := e.RunCampaign(ctx, campID); err == nil {
		t.Fatal("wave 1 was unreachable, so the first run must freeze")
	}
	if camp, _ := st.GetCampaign(ctx, campID); camp.State != domain.CampaignPaused {
		t.Fatalf("campaign state %s, want paused", camp.State)
	}
	if rest.installed != "7.24.2" {
		t.Fatal("the first run already installed an unproven build")
	}

	// The device is reachable now; nothing else changed.
	if err := e.ResumeCampaign(ctx, campID); err != nil {
		t.Fatalf("resume: %v", err)
	}
	if rest.checks == 0 {
		t.Fatal("the resume never reached wave 1, so it proves nothing about the gate there")
	}
	if rest.installed != "7.24.2" {
		t.Errorf("the resume installed %s - a build no canary booted. The evidence was never "+
			"recomputed on the path that skips finished waves", rest.installed)
	}
}

// A row the planner seeded is not evidence. AddCampaignDevice writes
// ToVersion = the campaign's target at PLAN time, before anything has touched
// the device, so a gate that matched on the version alone would read its own
// plan back as proof and roll the fleet having installed nothing anywhere.
func TestAPendingRowIsNotEvidenceEvenAtTheTargetVersion(t *testing.T) {
	const target = "7.24.2"
	if v, ok := campaignDeviceProvesTheBuild(domain.CampaignDevice{State: domain.CDPending, ToVersion: target}); ok {
		t.Errorf("a pending row proved %q - the planner's own seed came back as evidence", v)
	}
	if v, ok := campaignDeviceProvesTheBuild(domain.CampaignDevice{State: domain.CDFailed, ToVersion: target}); ok {
		t.Errorf("a failed row proved %q - a device that did not come back is not evidence", v)
	}
	for _, cdState := range []domain.CampaignDeviceState{domain.CDOK, domain.CDSkipped} {
		v, ok := campaignDeviceProvesTheBuild(domain.CampaignDevice{State: cdState, ToVersion: target})
		if !ok || v != target {
			t.Errorf("%s row: got (%q,%v), want (%q,true) - a device verified on a build IS evidence",
				cdState, v, ok, target)
		}
	}
}

// And the gate must let a resume THROUGH once the canary really did upgrade,
// or a frozen campaign could never be finished.
//
// The campaign must be FROZEN and then RESUMED for this to mean anything. An
// earlier version only called RunCampaign, so it ran the fresh-run gate that
// its siblings already cover, and stayed green when the resume path was
// mutated to freeze unconditionally - a test passing for a reason unrelated to
// the property in its name. Wave 1 is unreachable once, so the first run
// freezes with wave 0 already complete: that is the only way to reach the
// "wave finished in a previous run" branch.
func TestResumeProceedsOnceTheCanaryHasUpgraded(t *testing.T) {
	const target = "7.24.2"
	canary := &fakeFirmwareSession{
		fakeCampaignSession: fakeCampaignSession{
			fakeSession: fakeSession{version: "7.23.1", uptime: 20 * time.Second},
			installed:   "7.23.1", deviceChain: "stable",
		},
		target: target,
	}
	rest := &fakeCampaignSession{
		fakeSession: fakeSession{version: target},
		installed:   target, deviceChain: "stable", // already current
	}
	dialer := &flakyDialer{session: canary}
	canary.dialer = dialer
	// Unreachable exactly once: enough to freeze the first run after wave 0 has
	// finished, so the resume takes the wave-0-already-complete branch.
	restDialer := &flakyDialer{session: rest, failNext: 1}
	e, st := campaignTestEngine(t, &splitDialer{first: "canary", a: dialer, b: restDialer})
	ctx := context.Background()

	c1, _ := st.CreateDevice(ctx, domain.Device{Name: "canary", Address: "x"})
	c2, _ := st.CreateDevice(ctx, domain.Device{Name: "prod", Address: "y"})
	campID, err := e.PlanCampaign(ctx, domain.UpdateCampaign{
		Name: "c", TargetVersion: target, BatchSize: 1,
	}, domain.TargetSelector{Devices: []int64{c1, c2}})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.RunCampaign(ctx, campID); err == nil {
		t.Fatal("wave 1 was unreachable, so the first run must freeze")
	}
	if camp, _ := st.GetCampaign(ctx, campID); camp.State != domain.CampaignPaused {
		t.Fatalf("campaign state %s, want paused", camp.State)
	}

	if err := e.ResumeCampaign(ctx, campID); err != nil {
		t.Fatalf("the canary upgraded, so the resume must roll: %v", err)
	}
	if rest.checks == 0 {
		t.Error("wave 1 never ran despite a canary that genuinely upgraded")
	}
	if camp, _ := st.GetCampaign(ctx, campID); camp.State != domain.CampaignDone {
		t.Errorf("campaign state %s, want done: the resume did not finish the rollout", camp.State)
	}
}

// splitDialer routes one device to a dedicated dialer (so it can simulate a
// reboot) and the rest to a plain one.
type splitDialer struct {
	first string
	a     Dialer
	b     Dialer
}

func (d *splitDialer) Dial(ctx context.Context, dev domain.Device) (driver.Session, error) {
	if dev.Name == d.first {
		return d.a.Dial(ctx, dev)
	}
	return d.b.Dial(ctx, dev)
}

// A device that is already current needs nothing, whatever chain it sits on.
// Order matters here: if the chain guard ran before the already-current check,
// a box on `testing` with nothing to install would be told it is "out of THIS
// campaign — re-plan with --target or --channel", which is a demand for
// operator action on a device that is already in the desired state.
//
// Both orders leave it skipped and install nothing, so only the REASON
// distinguishes them — which is why this asserts the message.
func TestAlreadyCurrentBeatsTheChainGuard(t *testing.T) {
	s := &fakeCampaignSession{
		fakeSession: fakeSession{version: "7.25beta3"},
		installed:   "7.25beta3", deviceChain: "testing", // no `latest`: nothing on offer
	}
	e, st := campaignTestEngine(t, &namedDialer{sessions: map[string]driver.Session{"r1": s}})
	ctx := context.Background()

	id, _ := st.CreateDevice(ctx, domain.Device{Name: "r1", Address: "x"})
	campID, err := e.PlanCampaign(ctx, domain.UpdateCampaign{
		Name: "c", BatchSize: 1, // unpinned, no chain named
	}, domain.TargetSelector{Devices: []int64{id}})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.RunCampaign(ctx, campID); err != nil {
		t.Fatalf("a single-device campaign with nothing to do is not a failure: %v", err)
	}
	why := campaignDeviceError(t, st, campID, "r1")
	if !strings.Contains(why, "already current") {
		t.Errorf("a device with nothing to install must be told so, not sent to re-plan: %s", why)
	}
	if s.installs != 0 {
		t.Errorf("installed %d time(s) on a device that was already current", s.installs)
	}
}

// healthCheckWave must judge the PERSISTED rows, not the caller's snapshot.
//
// A snapshot taken before the wave ran still calls skipped devices CDPending,
// so trusting it makes this gate dial devices the campaign already dropped —
// and a dial error here freezes the whole fleet, over a device that is not in
// it.
func TestHealthCheckJudgesTheStoredRowsNotTheCallersSnapshot(t *testing.T) {
	dropped := &fakeCampaignSession{
		fakeSession: fakeSession{version: "7.24.2"},
		installed:   "7.24.2", deviceChain: "testing",
	}
	counting := &countingDialer{inner: &namedDialer{sessions: map[string]driver.Session{
		"dropped": dropped,
	}}}
	e, st := campaignTestEngine(t, counting)
	ctx := context.Background()

	id, _ := st.CreateDevice(ctx, domain.Device{Name: "dropped", Address: "x"})
	campID, err := e.PlanCampaign(ctx, domain.UpdateCampaign{Name: "c", BatchSize: 1},
		domain.TargetSelector{Devices: []int64{id}})
	if err != nil {
		t.Fatal(err)
	}
	// The device was skipped DURING the run: the store knows, the snapshot the
	// wave loop is holding does not.
	if err := st.SetCampaignDevice(ctx, campID, id, domain.CDSkipped, "7.24.2",
		"device is on the \"testing\" chain"); err != nil {
		t.Fatal(err)
	}
	stale := []domain.CampaignDevice{{CampaignID: campID, DeviceID: id, Wave: 0, State: domain.CDPending}}

	if err := e.healthCheckWave(ctx, campID, stale); err != nil {
		t.Fatalf("a wave whose only device was dropped has nothing to health-check: %v", err)
	}
	if counting.dials != 0 {
		t.Errorf("the health check dialled a device this campaign had already skipped (%d dials). "+
			"Unreachable, that device would freeze a fleet it is not even part of", counting.dials)
	}

	// A device that really did upgrade IS examined, or the gate checks nothing.
	if err := st.SetCampaignDevice(ctx, campID, id, domain.CDOK, "7.24.2", ""); err != nil {
		t.Fatal(err)
	}
	if err := e.healthCheckWave(ctx, campID, stale); err != nil {
		t.Fatalf("health check on an upgraded device: %v", err)
	}
	if counting.dials == 0 {
		t.Error("the health check examined nothing for a device recorded as upgraded")
	}
}

// countingDialer records how many times the engine actually reached for a
// device, which is the difference between "decided not to touch it" and
// "touched it and happened to survive".
type countingDialer struct {
	inner Dialer
	dials int
}

func (d *countingDialer) Dial(ctx context.Context, dev domain.Device) (driver.Session, error) {
	d.dials++
	return d.inner.Dial(ctx, dev)
}

// An unpinned campaign has no target to check the canary against after the
// soak, so for years the post-soak gate compared nothing on exactly the
// campaigns the chain guard exists for. The row knows: ToVersion is the build
// the device came back on.
//
// Rolling a canary back mid-soak is the case — a human netinstalls it, or an
// automation reverts it — and the fleet then reboots onto a build its canary is
// no longer running, which is the one thing the soak is there to prevent.
func TestSoakCatchesACanaryRolledBackOnAnUnpinnedCampaign(t *testing.T) {
	canary := &fakeCampaignSession{
		fakeSession: fakeSession{version: "7.23.1"}, // rolled back during the soak
		installed:   "7.23.1", deviceChain: "stable",
	}
	e, st := campaignTestEngine(t, &namedDialer{sessions: map[string]driver.Session{"canary": canary}})
	ctx := context.Background()

	id, _ := st.CreateDevice(ctx, domain.Device{Name: "canary", Address: "x"})
	campID, err := e.PlanCampaign(ctx, domain.UpdateCampaign{Name: "c", BatchSize: 1},
		domain.TargetSelector{Devices: []int64{id}})
	if err != nil {
		t.Fatal(err)
	}
	if camp, _ := st.GetCampaign(ctx, campID); camp.TargetVersion != "" {
		t.Fatalf("this test is about UNPINNED campaigns, got target %q", camp.TargetVersion)
	}
	wave := []domain.CampaignDevice{{CampaignID: campID, DeviceID: id, Wave: 0}}

	// The canary upgraded to 7.24.2 and the row says so.
	if err := st.SetCampaignDevice(ctx, campID, id, domain.CDOK, "7.24.2", ""); err != nil {
		t.Fatal(err)
	}
	err = e.healthCheckWave(ctx, campID, wave)
	if err == nil {
		t.Fatal("the canary is running 7.23.1 but proved 7.24.2, and the soak gate passed it — " +
			"wave 1 would reboot the fleet onto a build no canary is running")
	}
	if !strings.Contains(err.Error(), "7.24.2") || !strings.Contains(err.Error(), "7.23.1") {
		t.Errorf("the drift error should name both what it found and what it expected: %v", err)
	}

	// And it must not cry drift when the canary is still on its build.
	if err := st.SetCampaignDevice(ctx, campID, id, domain.CDOK, "7.23.1", ""); err != nil {
		t.Fatal(err)
	}
	if err := e.healthCheckWave(ctx, campID, wave); err != nil {
		t.Errorf("canary is on the build it proved, yet the gate failed it: %v", err)
	}
}

// An unreadable device in a LATER wave must not freeze the rollout.
//
// Failing the canary is right: the evidence gate blocks on wave 0, and only a
// failure is retried on resume. Applying that to every wave turns "skip one
// device, patch the fleet" into "patch nothing" — and unclearably so, because
// the retry re-reads the same unreadable device and freezes again. One router
// gonetik cannot read is not a reason to stop patching the rest.
func TestAnUnreadableDeviceInALaterWaveDoesNotFreezeTheFleet(t *testing.T) {
	// Canary upgrades cleanly and proves 7.24.2.
	canary := &fakeFirmwareSession{
		fakeCampaignSession: fakeCampaignSession{
			fakeSession: fakeSession{version: "7.24.2", uptime: 20 * time.Second},
			installed:   "7.23.1", deviceChain: "stable",
		},
		target: "7.24.2",
	}
	canaryDialer := &flakyDialer{session: canary}
	canary.dialer = canaryDialer

	// Wave 1 runs in device_id order, so the unreadable one is reached first.
	//
	// It reboots, like every fake here that a permissive regression could make
	// install: on one that never comes back, such a regression burns
	// waitForReturn's 6-minute budget and reports the fixture instead of the
	// bug.
	unreadable := &fakeFirmwareSession{
		fakeCampaignSession: fakeCampaignSession{
			fakeSession: fakeSession{version: "7.24.2", uptime: 20 * time.Second},
			installed:   "", deviceChain: "stable",
		},
		target: "",
	}
	unreadableDialer := &flakyDialer{session: unreadable}
	unreadable.dialer = unreadableDialer
	needsPatch := &fakeFirmwareSession{
		fakeCampaignSession: fakeCampaignSession{
			fakeSession: fakeSession{version: "7.24.2", uptime: 20 * time.Second},
			installed:   "7.23.1", deviceChain: "stable",
		},
		target: "7.24.2",
	}
	patchDialer := &flakyDialer{session: needsPatch}
	needsPatch.dialer = patchDialer

	e, st := campaignTestEngine(t, &multiDialer{sessions: map[string]Dialer{
		"canary":     canaryDialer,
		"unreadable": unreadableDialer,
		"needspatch": patchDialer,
	}})
	ctx := context.Background()

	c1, _ := st.CreateDevice(ctx, domain.Device{Name: "canary", Address: "x"})
	c2, _ := st.CreateDevice(ctx, domain.Device{Name: "unreadable", Address: "y"})
	c3, _ := st.CreateDevice(ctx, domain.Device{Name: "needspatch", Address: "z"})
	campID, err := e.PlanCampaign(ctx, domain.UpdateCampaign{Name: "c", BatchSize: 2},
		domain.TargetSelector{Devices: []int64{c1, c2, c3}})
	if err != nil {
		t.Fatal(err)
	}

	if err := e.RunCampaign(ctx, campID); err != nil {
		t.Fatalf("one unreadable device in wave 1 froze the whole rollout: %v", err)
	}
	states := campaignStates(t, st, campID)
	if states["unreadable"] != domain.CDSkipped {
		t.Errorf("unreadable device state = %s, want %s: failing it freezes the campaign, and the "+
			"resume re-reads the same device and freezes again", states["unreadable"], domain.CDSkipped)
	}
	if states["needspatch"] != domain.CDOK {
		t.Errorf("the device behind it was left at %s: the fleet stopped being patched over one "+
			"router nobody could read", states["needspatch"])
	}
	if camp, _ := st.GetCampaign(ctx, campID); camp.State != domain.CampaignDone {
		t.Errorf("campaign state %s, want done", camp.State)
	}
}

// multiDialer routes by device name to a whole Dialer, so devices that need a
// flakyDialer of their own (anything that reboots) can sit beside ones that do
// not.
type multiDialer struct{ sessions map[string]Dialer }

func (d *multiDialer) Dial(ctx context.Context, dev domain.Device) (driver.Session, error) {
	inner, ok := d.sessions[dev.Name]
	if !ok {
		return nil, fmt.Errorf("no dialer for %s", dev.Name)
	}
	return inner.Dial(ctx, dev)
}

// The drift check has to hold through a RESUME: wave 0 is health-checked there
// with no soak, so a canary that drifted off its build must stop the rollout on
// that path too, not only on the post-soak one.
func TestResumeRefusesToRollWhenTheCanaryDriftedOffItsBuild(t *testing.T) {
	canary := &fakeFirmwareSession{
		fakeCampaignSession: fakeCampaignSession{
			fakeSession: fakeSession{version: "7.24.2", uptime: 20 * time.Second},
			installed:   "7.23.1", deviceChain: "stable",
		},
		target: "7.24.2",
	}
	canaryDialer := &flakyDialer{session: canary}
	canary.dialer = canaryDialer
	// Unreachable once, so the first run freezes with wave 0 complete — the
	// only way to reach the resume path's health check.
	rest := &fakeFirmwareSession{
		fakeCampaignSession: fakeCampaignSession{
			fakeSession: fakeSession{version: "7.24.2", uptime: 20 * time.Second},
			installed:   "7.23.1", deviceChain: "stable",
		},
		target: "7.24.2",
	}
	restDialer := &flakyDialer{session: rest, failNext: 1}
	rest.dialer = restDialer
	e, st := campaignTestEngine(t, &splitDialer{first: "canary", a: canaryDialer, b: restDialer})
	ctx := context.Background()

	c1, _ := st.CreateDevice(ctx, domain.Device{Name: "canary", Address: "x"})
	c2, _ := st.CreateDevice(ctx, domain.Device{Name: "prod", Address: "y"})
	campID, err := e.PlanCampaign(ctx, domain.UpdateCampaign{Name: "c", BatchSize: 1},
		domain.TargetSelector{Devices: []int64{c1, c2}})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.RunCampaign(ctx, campID); err == nil {
		t.Fatal("wave 1 was unreachable, so the first run must freeze")
	}
	if got := campaignStates(t, st, campID)["canary"]; got != domain.CDOK {
		t.Fatalf("canary state = %s, want %s: this test needs a canary that really upgraded", got, domain.CDOK)
	}

	// Someone rolls the canary back while the campaign sits frozen.
	canary.version = "7.23.1"

	err = e.ResumeCampaign(ctx, campID)
	if err == nil {
		t.Fatal("the canary is no longer running the build it proved, so the resume must not roll the fleet")
	}
	if !strings.Contains(err.Error(), "drifted") {
		t.Errorf("froze for the wrong reason: %v", err)
	}
	if rest.installed != "7.23.1" {
		t.Errorf("wave 1 installed %s on the strength of a canary that had been rolled back", rest.installed)
	}
}

// The pending-row filter has to hold where it is USED, not only in the helper.
//
// AddCampaignDevice seeds every row with ToVersion = the campaign's target at
// plan time, so a version-only match in the gate loop would read the planner's
// own seed back as proof. RunCampaign cannot produce this input — wave 0
// reaches the gate only once every row is terminal — so the gate is called
// directly; that is the only way to reach it.
func TestCanaryEvidenceRejectsAWaveOfPlannerSeededRows(t *testing.T) {
	const target = "7.24.2"
	e, st := campaignTestEngine(t, &namedDialer{sessions: map[string]driver.Session{}})
	ctx := context.Background()

	id, _ := st.CreateDevice(ctx, domain.Device{Name: "r1", Address: "x"})
	campID, err := e.PlanCampaign(ctx, domain.UpdateCampaign{
		Name: "c", TargetVersion: target, BatchSize: 1,
	}, domain.TargetSelector{Devices: []int64{id}})
	if err != nil {
		t.Fatal(err)
	}
	rows, err := st.CampaignDevices(ctx, campID)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].State != domain.CDPending {
		t.Fatalf("expected one pending row, got %+v", rows)
	}
	if rows[0].ToVersion != target {
		t.Logf("the planner no longer seeds ToVersion (%q); the rejection must still hold", rows[0].ToVersion)
	}

	proof, err := e.canaryEvidence(ctx, campID, rows)
	if err == nil {
		t.Fatalf("a wave of untouched pending rows was accepted as proof of %v — the campaign would "+
			"roll the fleet having installed nothing anywhere", proof.builds())
	}
	if !strings.Contains(err.Error(), "verified to be running any build") {
		t.Errorf("rejected for the wrong reason: %v", err)
	}
}

// The unreadable-device rule does not depend on whether a target is pinned.
//
// Deciding it inside the unpinned arm left a PINNED campaign — the recommended
// way to run one — failing such a device in any wave, freezing the fleet, and
// re-freezing on every resume, because the retry reads the same nothing.
func TestPinnedCampaignDoesNotFreezeOnAnUnreadableLaterWaveDevice(t *testing.T) {
	const target = "7.24.2"
	canary := &fakeFirmwareSession{
		fakeCampaignSession: fakeCampaignSession{
			fakeSession: fakeSession{version: target, uptime: 20 * time.Second},
			installed:   "7.23.1", deviceChain: "stable",
		},
		target: target,
	}
	canaryDialer := &flakyDialer{session: canary}
	canary.dialer = canaryDialer

	unreadable := &fakeFirmwareSession{
		fakeCampaignSession: fakeCampaignSession{
			fakeSession: fakeSession{version: target, uptime: 20 * time.Second},
			installed:   "", deviceChain: "stable",
		},
		target: "",
	}
	unreadableDialer := &flakyDialer{session: unreadable}
	unreadable.dialer = unreadableDialer

	e, st := campaignTestEngine(t, &multiDialer{sessions: map[string]Dialer{
		"canary": canaryDialer, "unreadable": unreadableDialer,
	}})
	ctx := context.Background()

	c1, _ := st.CreateDevice(ctx, domain.Device{Name: "canary", Address: "x"})
	c2, _ := st.CreateDevice(ctx, domain.Device{Name: "unreadable", Address: "y"})
	campID, err := e.PlanCampaign(ctx, domain.UpdateCampaign{
		Name: "c", TargetVersion: target, BatchSize: 1,
	}, domain.TargetSelector{Devices: []int64{c1, c2}})
	if err != nil {
		t.Fatal(err)
	}

	if err := e.RunCampaign(ctx, campID); err != nil {
		t.Fatalf("a pinned campaign froze over one unreadable later-wave device, and every resume "+
			"reads the same nothing: %v", err)
	}
	if got := campaignStates(t, st, campID)["unreadable"]; got != domain.CDSkipped {
		t.Errorf("unreadable device state = %s, want %s", got, domain.CDSkipped)
	}
}

// A device gonetik could not read is not one it chose to pass over, and the
// only aggregate alarm needs OK == 0 — one readable canary suppresses it. So a
// RouterOS release that renamed the installed-version field would skip a whole
// fleet and report a successful campaign unless the tally counts them apart.
func TestTheTallyCountsDevicesItCouldNotReadSeparately(t *testing.T) {
	canary := &fakeFirmwareSession{
		fakeCampaignSession: fakeCampaignSession{
			fakeSession: fakeSession{version: "7.24.2", uptime: 20 * time.Second},
			installed:   "7.23.1", deviceChain: "stable",
		},
		target: "7.24.2",
	}
	canaryDialer := &flakyDialer{session: canary}
	canary.dialer = canaryDialer
	unreadable := &fakeFirmwareSession{
		fakeCampaignSession: fakeCampaignSession{
			fakeSession: fakeSession{version: "7.24.2", uptime: 20 * time.Second},
			installed:   "", deviceChain: "stable",
		},
		target: "",
	}
	unreadableDialer := &flakyDialer{session: unreadable}
	unreadable.dialer = unreadableDialer
	// An ORDINARY skip beside it, or the test shows only that unread devices
	// are counted — not that they are counted APART. Counting every skip as
	// unread would fire the "could not read some devices" alarm on a fleet that
	// was read perfectly well.
	//
	// It reboots like the others: the regression that would break this test
	// makes it INSTALL, and a fake that cannot come back turns that into
	// waitForReturn's 6-minute budget instead of an assertion.
	current := &fakeFirmwareSession{
		fakeCampaignSession: fakeCampaignSession{
			fakeSession: fakeSession{version: "7.24.2", uptime: 20 * time.Second},
			installed:   "7.24.2", deviceChain: "stable", // already current
		},
		target: "7.24.2",
	}
	currentDialer := &flakyDialer{session: current}
	current.dialer = currentDialer

	e, st := campaignTestEngine(t, &multiDialer{sessions: map[string]Dialer{
		"canary":     canaryDialer,
		"unreadable": unreadableDialer,
		"current":    currentDialer,
	}})
	ctx := context.Background()

	c1, _ := st.CreateDevice(ctx, domain.Device{Name: "canary", Address: "x"})
	c2, _ := st.CreateDevice(ctx, domain.Device{Name: "unreadable", Address: "y"})
	c3, _ := st.CreateDevice(ctx, domain.Device{Name: "current", Address: "z"})
	campID, err := e.PlanCampaign(ctx, domain.UpdateCampaign{Name: "c", BatchSize: 2},
		domain.TargetSelector{Devices: []int64{c1, c2, c3}})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.RunCampaign(ctx, campID); err != nil {
		t.Fatal(err)
	}

	out, err := e.CampaignTally(ctx, campID)
	if err != nil {
		t.Fatal(err)
	}
	if out.Unread != 1 {
		t.Errorf("tally = %+v, want Unread 1: an unread device reported as an ordinary skip is how a "+
			"fleet stops being patched with nobody told", out)
	}
	if out.Skipped != 2 {
		t.Errorf("tally = %+v, want Skipped 2: Unread is carved OUT of Skipped, and the already-current "+
			"device is an ordinary skip that must NOT be counted unread", out)
	}
	if out.OK != 1 {
		t.Errorf("tally = %+v, want OK 1 — and note OK > 0 is exactly why the "+
			"'upgraded nothing' alarm cannot catch this", out)
	}
}

// Coming back from the reboot reporting no version is the same "unread" case as
// the two before the check, arriving after the install. Recorded ok it is a
// permanent row the evidence gate then rejects, and no resume revisits an ok
// row — so the campaign could only ever be abandoned.
func TestACanaryThatComesBackWithNoVersionFailsRatherThanBeingRecordedOK(t *testing.T) {
	canary := &fakeFirmwareSession{
		fakeCampaignSession: fakeCampaignSession{
			fakeSession: fakeSession{version: "7.23.1", uptime: 20 * time.Second},
			installed:   "7.23.1", deviceChain: "stable",
		},
		target:              "7.24.2",
		versionAfterInstall: strptr(""),
	}
	canaryDialer := &flakyDialer{session: canary}
	canary.dialer = canaryDialer
	e, st := campaignTestEngine(t, &namedDialer{sessions: map[string]driver.Session{}})
	e.Dialer = canaryDialer
	ctx := context.Background()

	c1, _ := st.CreateDevice(ctx, domain.Device{Name: "canary", Address: "x"})
	campID, err := e.PlanCampaign(ctx, domain.UpdateCampaign{Name: "c", BatchSize: 1},
		domain.TargetSelector{Devices: []int64{c1}})
	if err != nil {
		t.Fatal(err)
	}

	if err := e.RunCampaign(ctx, campID); err == nil {
		t.Fatal("the canary came back reporting no version, so nothing confirms what it is running")
	}
	if got := campaignStates(t, st, campID)["canary"]; got != domain.CDFailed {
		t.Errorf("canary state = %s, want %s: an ok row here is permanent, and the evidence gate "+
			"then rejects it while no resume can retry it", got, domain.CDFailed)
	}
}

// There are TWO ways back from a reboot — the install and the RouterBOOT
// activation — and the verification used to be written out twice, so a check
// added to one did not reach the other. An unpinned campaign with firmware
// enabled took the second path with no version check at all, recording ok with
// an empty version: a permanent row the evidence gate then rejects, on a device
// no resume revisits.
func TestAFirmwareRebootThatLosesTheVersionFailsToo(t *testing.T) {
	fs := &fakeFirmwareSession{
		fakeCampaignSession: fakeCampaignSession{
			fakeSession: fakeSession{version: "7.23.1", uptime: 20 * time.Second},
			installed:   "7.23.1", deviceChain: "stable",
		},
		target:               "7.24.2",
		versionAfterFirmware: strptr(""),
	}
	dialer := &flakyDialer{session: fs}
	fs.dialer = dialer
	e, st := campaignTestEngine(t, dialer)
	ctx := context.Background()

	id, _ := st.CreateDevice(ctx, domain.Device{Name: "r1", Address: "x"})
	// Unpinned: with a target pinned the version comparison catches this by
	// accident, which is how it stayed hidden.
	campID, err := e.PlanCampaign(ctx, domain.UpdateCampaign{
		Name: "c", BatchSize: 1, UpgradeFirmware: true,
	}, domain.TargetSelector{Devices: []int64{id}})
	if err != nil {
		t.Fatal(err)
	}

	if err := e.RunCampaign(ctx, campID); err == nil {
		t.Fatal("the device came back from the firmware reboot reporting no version")
	}
	if fs.firmwareCalls != 1 {
		t.Fatalf("firmware stage did not run (%d calls), so this proves nothing about it", fs.firmwareCalls)
	}
	if got := campaignStates(t, st, campID)["r1"]; got != domain.CDFailed {
		t.Errorf("device state = %s, want %s: an ok row with no version is permanent and proves "+
			"nothing, so the campaign could only be abandoned", got, domain.CDFailed)
	}
}

// A device that cannot reach the pinned target FAILS, in every wave.
//
// It is tempting to treat this like an unreadable device and skip it so the
// fleet keeps moving, but the two mean opposite things. Unreadable means
// gonetik cannot judge the device; this means the campaign cannot deliver what
// the operator asked for. Skipping it makes 199 devices that never reached the
// pinned version read exactly like 199 that were already on it — a green
// campaign over an unpatched fleet.
func TestAPinnedCampaignFailsALaterWaveDeviceThatCannotReachTheTarget(t *testing.T) {
	const target = "7.24.2"
	canary := &fakeFirmwareSession{
		fakeCampaignSession: fakeCampaignSession{
			fakeSession: fakeSession{version: target, uptime: 20 * time.Second},
			installed:   "7.23.1", deviceChain: "stable",
		},
		target: target,
	}
	canaryDialer := &flakyDialer{session: canary}
	canary.dialer = canaryDialer

	// Wave 1: its chain has moved on and no longer offers the pinned version.
	drifted := &fakeFirmwareSession{
		fakeCampaignSession: fakeCampaignSession{
			fakeSession: fakeSession{version: "7.23.1", uptime: 20 * time.Second},
			installed:   "7.23.1", deviceChain: "stable",
		},
		target: "7.25.1",
	}
	driftedDialer := &flakyDialer{session: drifted}
	drifted.dialer = driftedDialer

	e, st := campaignTestEngine(t, &multiDialer{sessions: map[string]Dialer{
		"canary": canaryDialer, "drifted": driftedDialer,
	}})
	ctx := context.Background()

	c1, _ := st.CreateDevice(ctx, domain.Device{Name: "canary", Address: "x"})
	c2, _ := st.CreateDevice(ctx, domain.Device{Name: "drifted", Address: "y"})
	campID, err := e.PlanCampaign(ctx, domain.UpdateCampaign{
		Name: "c", TargetVersion: target, BatchSize: 1,
	}, domain.TargetSelector{Devices: []int64{c1, c2}})
	if err != nil {
		t.Fatal(err)
	}

	err = e.RunCampaign(ctx, campID)
	if err == nil {
		t.Fatal("wave 1 cannot reach the pinned version, so the campaign must stop rather than " +
			"quietly finish over an unpatched device")
	}
	if got := campaignStates(t, st, campID)["drifted"]; got != domain.CDFailed {
		t.Errorf("drifted device state = %s, want %s: a skip here is permanent and never retried, "+
			"and the campaign would report success", got, domain.CDFailed)
	}
	if drifted.installed != "7.23.1" {
		t.Errorf("the device was installed to %s, which is not the pinned target", drifted.installed)
	}
	// The freeze must name the fix, and it is not "resume": the chain moved.
	if reason := campaignDeviceError(t, st, campID, "drifted"); !strings.Contains(reason, "now offers 7.25.1") {
		t.Errorf("the failure does not say the chain moved to a different version, so an operator "+
			"cannot tell it from a chain that offers nothing at all: %q", reason)
	}
}

func strptr(s string) *string { return &s }

// The RouterBOOT activation reboot must bring back the SAME build the install
// just verified — on an unpinned campaign too, where there is no target to
// compare against.
//
// Verifying only against a pinned target meant an unpinned campaign checked
// nothing here: a device coming back on its other partition was recorded as a
// successful upgrade, and then became the canary's proof for the rest of the
// fleet.
func TestAFirmwareRebootOntoADifferentBuildFailsOnAnUnpinnedCampaign(t *testing.T) {
	fs := &fakeFirmwareSession{
		fakeCampaignSession: fakeCampaignSession{
			fakeSession: fakeSession{version: "7.23.1", uptime: 20 * time.Second},
			installed:   "7.23.1", deviceChain: "stable",
		},
		target: "7.24.2",
		// Comes back on the previous partition.
		versionAfterFirmware: strptr("7.21"),
	}
	dialer := &flakyDialer{session: fs}
	fs.dialer = dialer
	e, st := campaignTestEngine(t, dialer)
	ctx := context.Background()

	id, _ := st.CreateDevice(ctx, domain.Device{Name: "r1", Address: "x"})
	campID, err := e.PlanCampaign(ctx, domain.UpdateCampaign{
		Name: "c", BatchSize: 1, UpgradeFirmware: true, // unpinned
	}, domain.TargetSelector{Devices: []int64{id}})
	if err != nil {
		t.Fatal(err)
	}

	if err := e.RunCampaign(ctx, campID); err == nil {
		t.Fatal("the device came back from the firmware reboot on 7.21, not the 7.24.2 it had just " +
			"been verified on")
	}
	if fs.firmwareCalls != 1 {
		t.Fatalf("the firmware stage did not run (%d calls)", fs.firmwareCalls)
	}
	if got := campaignStates(t, st, campID)["r1"]; got != domain.CDFailed {
		t.Errorf("device state = %s, want %s: recorded ok, it would become the canary's proof and "+
			"gate the rest of the fleet on a build nothing verified", got, domain.CDFailed)
	}
}

// The pinned "this chain has nothing at all" branch fails in every wave too.
//
// Its sibling — the chain moved to a different version — is covered above; this
// is the case where the chain offers nothing, which reaches a different branch
// and would otherwise be free to become a silent skip.
func TestAPinnedCampaignFailsALaterWaveDeviceWhoseChainOffersNothing(t *testing.T) {
	const target = "7.24.2"
	canary := &fakeFirmwareSession{
		fakeCampaignSession: fakeCampaignSession{
			fakeSession: fakeSession{version: target, uptime: 20 * time.Second},
			installed:   "7.23.1", deviceChain: "stable",
		},
		target: target,
	}
	canaryDialer := &flakyDialer{session: canary}
	canary.dialer = canaryDialer

	// Nothing on offer, and not at the target either.
	stuck := &fakeFirmwareSession{
		fakeCampaignSession: fakeCampaignSession{
			fakeSession: fakeSession{version: "7.19.4", uptime: 20 * time.Second},
			installed:   "7.19.4", deviceChain: "long-term",
		},
		target: "7.19.4", // installed == target, so nothing is available
	}
	stuckDialer := &flakyDialer{session: stuck}
	stuck.dialer = stuckDialer

	e, st := campaignTestEngine(t, &multiDialer{sessions: map[string]Dialer{
		"canary": canaryDialer, "stuck": stuckDialer,
	}})
	ctx := context.Background()

	c1, _ := st.CreateDevice(ctx, domain.Device{Name: "canary", Address: "x"})
	c2, _ := st.CreateDevice(ctx, domain.Device{Name: "stuck", Address: "y"})
	campID, err := e.PlanCampaign(ctx, domain.UpdateCampaign{
		Name: "c", TargetVersion: target, BatchSize: 1,
	}, domain.TargetSelector{Devices: []int64{c1, c2}})
	if err != nil {
		t.Fatal(err)
	}

	if err := e.RunCampaign(ctx, campID); err == nil {
		t.Fatal("wave 1's chain cannot reach the pinned version, so the campaign must stop rather " +
			"than finish green over a device still on 7.19.4")
	}
	if got := campaignStates(t, st, campID)["stuck"]; got != domain.CDFailed {
		t.Errorf("state = %s, want %s: skipped is permanent and never retried, and the campaign "+
			"would report success over an unpatched device", got, domain.CDFailed)
	}
	if reason := campaignDeviceError(t, st, campID, "stuck"); !strings.Contains(reason, "offers no update") {
		t.Errorf("the failure does not say the chain has nothing at all, so an operator cannot tell "+
			"it from a chain that moved to a different version: %q", reason)
	}
}

// An install that did not take must not be recorded as an upgrade.
//
// DownloadInstall returns nil on an observed reboot, a dropped transport, and
// "no error and no reboot marker" alike — the driver defers confirmation to the
// caller. So the caller has to confirm, and verifying only against a PINNED
// target meant an unpinned campaign confirmed nothing: a router that came back
// on its old version (a bad download, no storage, wrong architecture) was
// recorded ok on that old version.
//
// It is worse than one wrong row. The ok row is permanent, healthCheckWave
// compares against that same wrong version and passes, and as the canary it
// becomes the proof — so every later device offered the real build is skipped
// as "no canary proved it", and the campaign finishes green having installed
// nothing anywhere.
func TestAnInstallThatDidNotTakeIsNotRecordedAsAnUpgrade(t *testing.T) {
	fs := &fakeFirmwareSession{
		fakeCampaignSession: fakeCampaignSession{
			fakeSession: fakeSession{version: "7.23.1", uptime: 20 * time.Second},
			installed:   "7.23.1", deviceChain: "stable",
		},
		target: "7.24.2",
		// Reboots, but comes back on the build it started from.
		versionAfterInstall: strptr("7.23.1"),
	}
	dialer := &flakyDialer{session: fs}
	fs.dialer = dialer
	e, st := campaignTestEngine(t, dialer)
	ctx := context.Background()

	id, _ := st.CreateDevice(ctx, domain.Device{Name: "r1", Address: "x"})
	// Unpinned: a pinned campaign catches this with the target comparison,
	// which is why it survived there.
	campID, err := e.PlanCampaign(ctx, domain.UpdateCampaign{Name: "c", BatchSize: 1},
		domain.TargetSelector{Devices: []int64{id}})
	if err != nil {
		t.Fatal(err)
	}

	if err := e.RunCampaign(ctx, campID); err == nil {
		t.Fatal("the device came back on 7.23.1 after being told to install 7.24.2")
	}
	if got := campaignStates(t, st, campID)["r1"]; got != domain.CDFailed {
		t.Errorf("state = %s, want %s: recorded ok on the old version, the row is permanent, the "+
			"soak compares against that same version and passes, and as the canary it becomes the "+
			"proof that skips the rest of the fleet", got, domain.CDFailed)
	}
	// For the right reason: a failure at the backup, the dial or the
	// empty-version check would satisfy the assertions above.
	if reason := campaignDeviceError(t, st, campID, "r1"); !strings.Contains(reason, "expected 7.24.2") {
		t.Errorf("failed before reaching the version check, so this proves nothing about it: %q", reason)
	}
}

// A device AHEAD of the pinned target has satisfied it.
//
// With exact equality it fell through to "the chain offers no update, so the
// pinned target cannot be reached" — which froze the whole fleet over a router
// that is NEWER than the campaign asks for, and said something untrue about it.
// Out-of-band CVE patching and RMA replacements both produce this.
func TestADeviceAheadOfThePinnedTargetSatisfiesIt(t *testing.T) {
	const target = "7.24.2"
	canary := &fakeFirmwareSession{
		fakeCampaignSession: fakeCampaignSession{
			fakeSession: fakeSession{version: target, uptime: 20 * time.Second},
			installed:   "7.23.1", deviceChain: "stable",
		},
		target: target,
	}
	canaryDialer := &flakyDialer{session: canary}
	canary.dialer = canaryDialer

	// Patched out of band during a CVE. Its chain still offers the pinned
	// build, so an install here would take it BACKWARDS — which is what makes
	// the assertion below able to fail at all. (With the chain offering
	// nothing, DownloadInstall would write the device's own version back and
	// the assertion could never fire.)
	ahead := &fakeFirmwareSession{
		fakeCampaignSession: fakeCampaignSession{
			fakeSession: fakeSession{version: "7.25.0", uptime: 20 * time.Second},
			installed:   "7.25.0", deviceChain: "stable",
		},
		target: target,
	}
	aheadDialer := &flakyDialer{session: ahead}
	ahead.dialer = aheadDialer

	e, st := campaignTestEngine(t, &multiDialer{sessions: map[string]Dialer{
		"a-canary": canaryDialer, "b-ahead": aheadDialer,
	}})
	ctx := context.Background()

	// Waves are assigned in device-NAME order, so the names decide which device
	// is the implicit canary. "a-canary" sorts first deliberately: this test is
	// about an ahead device in a LATER wave.
	c1, _ := st.CreateDevice(ctx, domain.Device{Name: "a-canary", Address: "x"})
	c2, _ := st.CreateDevice(ctx, domain.Device{Name: "b-ahead", Address: "y"})
	campID, err := e.PlanCampaign(ctx, domain.UpdateCampaign{
		Name: "c", TargetVersion: target, BatchSize: 1,
	}, domain.TargetSelector{Devices: []int64{c1, c2}})
	if err != nil {
		t.Fatal(err)
	}

	if err := e.RunCampaign(ctx, campID); err != nil {
		t.Fatalf("a device newer than the pinned target froze the fleet, and no resume can clear "+
			"it because the chain will say the same thing next time: %v", err)
	}
	if got := campaignStates(t, st, campID)["b-ahead"]; got != domain.CDSkipped {
		t.Errorf("state = %s, want %s", got, domain.CDSkipped)
	}
	if ahead.installed != "7.25.0" {
		t.Errorf("the device was moved to %s — a campaign must never take a router BACKWARDS to its "+
			"pinned target", ahead.installed)
	}
}

// A canary that is ahead of the pinned target proves nothing about it.
//
// The device satisfies the campaign for itself, so it is skipped — but the row
// then records ITS build, and a skipped row counts as proof. On a pinned
// campaign that proof is a version nobody asked for: every later device offered
// the actual target is refused as "no canary booted this build", the campaign
// reports done having installed nothing, and skipped rows are never revisited.
//
// A canary group is exactly the set of routers an operator hot-patches by hand
// during a CVE, and with no canary group the implicit canary is whichever
// device sorts first — so this is the ordinary case, not a corner.
func TestACanaryAheadOfThePinnedTargetStopsTheCampaign(t *testing.T) {
	const target = "7.24.2"
	// Sorts first, so it is the implicit canary.
	ahead := &fakeFirmwareSession{
		fakeCampaignSession: fakeCampaignSession{
			fakeSession: fakeSession{version: "7.25.0", uptime: 20 * time.Second},
			installed:   "7.25.0", deviceChain: "stable",
		},
		target: target,
	}
	aheadDialer := &flakyDialer{session: ahead}
	ahead.dialer = aheadDialer

	needsIt := &fakeFirmwareSession{
		fakeCampaignSession: fakeCampaignSession{
			fakeSession: fakeSession{version: target, uptime: 20 * time.Second},
			installed:   "7.23.1", deviceChain: "stable",
		},
		target: target,
	}
	needsItDialer := &flakyDialer{session: needsIt}
	needsIt.dialer = needsItDialer

	e, st := campaignTestEngine(t, &multiDialer{sessions: map[string]Dialer{
		"a-ahead": aheadDialer, "b-needs-it": needsItDialer,
	}})
	ctx := context.Background()

	c1, _ := st.CreateDevice(ctx, domain.Device{Name: "a-ahead", Address: "x"})
	c2, _ := st.CreateDevice(ctx, domain.Device{Name: "b-needs-it", Address: "y"})
	campID, err := e.PlanCampaign(ctx, domain.UpdateCampaign{
		Name: "c", TargetVersion: target, BatchSize: 1,
	}, domain.TargetSelector{Devices: []int64{c1, c2}})
	if err != nil {
		t.Fatal(err)
	}

	err = e.RunCampaign(ctx, campID)
	if err == nil {
		t.Fatal("the canary never booted the pinned build, so the fleet must not roll — and a " +
			"campaign that reports done here leaves every other device permanently skipped")
	}
	// The freeze comes from the device that was about to install, because that
	// is where the proof is needed.
	if !strings.Contains(err.Error(), "never booted it") {
		t.Errorf("froze for the wrong reason: %v", err)
	}
	if !strings.Contains(err.Error(), "canary") {
		t.Errorf("the freeze does not say the canary is the problem: %v", err)
	}
	if needsIt.installed != "7.23.1" {
		t.Errorf("the fleet rolled to %s behind a canary that never booted it", needsIt.installed)
	}

	// The resume path re-derives the proof before any later wave rolls, so it
	// stops here too. Nothing an operator does to the device changes a skipped
	// row, so the message has to say re-plan.
	err = e.ResumeCampaign(ctx, campID)
	if err == nil {
		t.Fatal("the resume rolled the fleet behind the same unproven canary")
	}
	if !strings.Contains(err.Error(), "never booted it") {
		t.Errorf("the resume stopped for a different reason: %v", err)
	}
	if needsIt.installed != "7.23.1" {
		t.Errorf("the resume installed %s behind a canary that never booted it", needsIt.installed)
	}
}

// A pre-release is neither covered by nor behind a pinned final release: it can
// branch before the fix the campaign pins, so gonetik cannot judge it either
// way. Such a device is out of THIS campaign — not claimed as patched, and not
// a reason to stop the rollout for everyone else.
func TestAPreReleaseIsNotTreatedAsPastAPinnedFinalRelease(t *testing.T) {
	const target = "7.24.2"
	canary := &fakeFirmwareSession{
		fakeCampaignSession: fakeCampaignSession{
			fakeSession: fakeSession{version: target, uptime: 20 * time.Second},
			installed:   "7.23.1", deviceChain: "stable",
		},
		target: target,
	}
	canaryDialer := &flakyDialer{session: canary}
	canary.dialer = canaryDialer

	// On the testing chain, numerically ahead of the pinned fix, and its chain
	// has nothing newer to offer.
	beta := &fakeFirmwareSession{
		fakeCampaignSession: fakeCampaignSession{
			fakeSession: fakeSession{version: "7.25beta3", uptime: 20 * time.Second},
			installed:   "7.25beta3", deviceChain: "testing",
		},
		target: "7.25beta3",
	}
	betaDialer := &flakyDialer{session: beta}
	beta.dialer = betaDialer

	e, st := campaignTestEngine(t, &multiDialer{sessions: map[string]Dialer{
		"a-canary": canaryDialer, "b-beta": betaDialer,
	}})
	campaignLog := &capturingHandler{}
	e.Logger = slog.New(campaignLog)
	ctx := context.Background()

	// Names decide the wave: "a-canary" sorts first and is the canary, so the
	// beta is judged as a later-wave device.
	c1, _ := st.CreateDevice(ctx, domain.Device{Name: "a-canary", Address: "x"})
	c2, _ := st.CreateDevice(ctx, domain.Device{Name: "b-beta", Address: "y"})
	campID, err := e.PlanCampaign(ctx, domain.UpdateCampaign{
		Name: "c", TargetVersion: target, BatchSize: 1,
	}, domain.TargetSelector{Devices: []int64{c1, c2}})
	if err != nil {
		t.Fatal(err)
	}

	if err := e.RunCampaign(ctx, campID); err != nil {
		t.Fatalf("one device on another release line stopped the whole fleet: %v", err)
	}
	// Out of THIS campaign — not "covered", which would claim 7.25beta3 carries
	// a fix that landed in 7.24.2, and not a failure, which would stop the
	// rollout for every other device over one that is not on this line.
	if got := campaignStates(t, st, campID)["b-beta"]; got != domain.CDSkipped {
		t.Errorf("state = %s, want %s", got, domain.CDSkipped)
	}
	// The classification, not just the resulting state: "covered" and "cannot
	// judge" both leave the device skipped and unmoved, so only this tells them
	// apart.
	if got := fitsTarget("7.25beta3", target); got != unrelatedToTarget {
		t.Errorf("fitsTarget(7.25beta3, %s) = %v, want %v — claiming the beta carries a fix that "+
			"landed in the final permanently skips a vulnerable router", target, got, unrelatedToTarget)
	}
	if reason := campaignDeviceError(t, st, campID, "b-beta"); !strings.Contains(reason, "cannot tell whether") {
		t.Errorf("the reason does not say gonetik could not judge it, so it reads as a deliberate "+
			"pass-over: %q", reason)
	}
	if beta.installed != "7.25beta3" {
		t.Errorf("the device was moved to %s: a campaign must not take a router off a build it "+
			"cannot compare against the target", beta.installed)
	}

	// The engine's completion report is the ONLY report on an API, web UI or
	// MCP run — there is no CLI tally after it — so the warning has to reach
	// the log, not merely be computable from the rows.
	if n, ok := campaignLog.warnedWith("not_confirmed"); !ok || n != 1 {
		t.Errorf("the completion report said not_confirmed=%v (present: %v), want 1: a router the "+
			"campaign could not place is unpatched, and this log line is the only place an API, "+
			"web UI or MCP run says so", n, ok)
	}

	// And the summary says it was left SHORT, not that it needed nothing. Both
	// are skips with a version on them; only the count tells them apart, and a
	// fleet reported as "complete: 1 upgraded, 1 skipped" reads identically to
	// one where the second device was already patched.
	out, err := e.CampaignTally(ctx, campID)
	if err != nil {
		t.Fatal(err)
	}
	if out.NotCovered != 1 {
		t.Errorf("tally = %+v, want NotCovered 1: a router the campaign could not place is "+
			"unpatched, and no resume revisits it", out)
	}
	if out.Skipped != 1 || out.OK != 1 {
		t.Errorf("tally = %+v, want 1 upgraded and 1 skipped", out)
	}
}

// fitsTarget decides whether a device is left alone, updated, or declared out
// of the campaign, so it is pinned directly: total over spellings, release
// lines, pre-releases and garbage.
func TestFitsTarget(t *testing.T) {
	for _, tc := range []struct {
		installed, target string
		want              targetFit
		why               string
	}{
		{"7.24.2", "7.24.2", atOrPastTarget, "the same build"},
		{"7.24", "7.24.0", atOrPastTarget, "the same build spelled two ways — reading this as behind " +
			"freezes the fleet over a device exactly where it was asked to be"},
		{"7.24.0", "7.24", atOrPastTarget, "and the other way round"},
		{"7.24.3", "7.24.2", atOrPastTarget, "a later patch on the same train carries what it patched"},

		{"7.23.1", "7.24.2", behindTarget, "genuinely behind — and the train does NOT matter in this " +
			"direction: 7.23 and 7.24 are different trains, and a device below the target plainly " +
			"does not have it"},
		{"7.24.0", "7.24.2", behindTarget, "behind by a patch"},

		// Neither covered nor behind: gonetik cannot tell, and both two-way
		// answers are harmful — "covered" strands a vulnerable router, "behind"
		// fails it and stops the rollout for everyone else.
		{"7.25.0", "7.24.2", unrelatedToTarget, "a different train: 7.25 can be cut before a backport " +
			"lands in 7.24.2, so being numerically higher proves nothing"},
		{"7.20.1", "7.19.6", unrelatedToTarget, "stable against a pinned long-term build is the same " +
			"question, and the one MikroTik's per-train fixes make real"},
		{"7.16", "6.49.21", unrelatedToTarget, "a different major line entirely"},
		{"6.49.21", "7.24.2", unrelatedToTarget, "and the other way round"},
		{"7.25beta3", "7.24.2", unrelatedToTarget, "a pre-release can branch before a fix that landed " +
			"in an earlier final, so being ahead of it proves nothing"},
		{"7.24.2", "7.25beta3", behindTarget, "but an operator who PINS a pre-release is asking for " +
			"it, and a device below it plainly does not have it"},
		{"7.25.0", "7.25beta3", unrelatedToTarget, "and a pre-release target is no better a comparison"},
		// Ahead on the SAME train, so the train check cannot refuse it: only
		// the installed-side pre-release rule can. A release candidate can
		// branch before the backport it is numerically past.
		{"7.25rc1", "7.25beta3", unrelatedToTarget, "an installed pre-release ahead on the same train"},
		{"7.24.3rc1", "7.24.2", unrelatedToTarget, "including one ahead of a final on its own train"},
		{"not-a-version", "7.24.2", unrelatedToTarget, "unparseable tells us nothing"},
		{"7.24.2", "not-a-version", unrelatedToTarget, "in either position"},
	} {
		if got := fitsTarget(tc.installed, tc.target); got != tc.want {
			t.Errorf("fitsTarget(%q, %q) = %v, want %v — %s",
				tc.installed, tc.target, got, tc.want, tc.why)
		}
	}
}

// Every gate that asks "is this that build" has to agree, or a row written with
// one spelling cannot satisfy a target written with another.
func TestSameBuild(t *testing.T) {
	for _, tc := range []struct {
		a, b string
		want bool
	}{
		{"7.24.2", "7.24.2", true},
		{"7.24", "7.24.0", true},
		{"7.24.0", "7.24", true},
		{"7.24.2", "7.24.3", false},
		{"7.24.2", "6.49.21", false},
		{"7.25beta3", "7.25beta3", true},
		{"7.25beta3", "7.25.0", false},
		{"garbage", "garbage", true},
		{"garbage", "7.24.2", false},
	} {
		if got := sameBuild(tc.a, tc.b); got != tc.want {
			t.Errorf("sameBuild(%q, %q) = %v, want %v", tc.a, tc.b, got, tc.want)
		}
	}
}

// The canary's proof is required only where an install is about to happen, so a
// fleet with nothing to install finishes — even when the canary sits ahead of
// the target and therefore proves only its own build.
func TestAnAlreadyPatchedFleetFinishesEvenWithACanaryAheadOfTheTarget(t *testing.T) {
	const target = "7.24.2"
	// Hot-patched past the target during a CVE, and its chain has nothing more.
	ahead := &fakeFirmwareSession{
		fakeCampaignSession: fakeCampaignSession{
			fakeSession: fakeSession{version: "7.25.0", uptime: 20 * time.Second},
			installed:   "7.25.0", deviceChain: "stable",
		},
		target: "7.25.0",
	}
	aheadDialer := &flakyDialer{session: ahead}
	ahead.dialer = aheadDialer

	// Exactly on the target already: nothing to install anywhere.
	done := &fakeFirmwareSession{
		fakeCampaignSession: fakeCampaignSession{
			fakeSession: fakeSession{version: target, uptime: 20 * time.Second},
			installed:   target, deviceChain: "stable",
		},
		target: target,
	}
	doneDialer := &flakyDialer{session: done}
	done.dialer = doneDialer

	// A SECOND device already on the target, so the counts are asymmetric: one
	// unconfirmed out of three skipped. With only one of each, inverting the
	// classification counts the other device and every number still holds.
	done2 := &fakeFirmwareSession{
		fakeCampaignSession: fakeCampaignSession{
			fakeSession: fakeSession{version: target, uptime: 20 * time.Second},
			installed:   target, deviceChain: "stable",
		},
		target: target,
	}
	done2Dialer := &flakyDialer{session: done2}
	done2.dialer = done2Dialer

	e, st := campaignTestEngine(t, &multiDialer{sessions: map[string]Dialer{
		"a-ahead": aheadDialer, "b-done": doneDialer, "c-done": done2Dialer,
	}})
	ctx := context.Background()

	c1, _ := st.CreateDevice(ctx, domain.Device{Name: "a-ahead", Address: "x"})
	c2, _ := st.CreateDevice(ctx, domain.Device{Name: "b-done", Address: "y"})
	c3, _ := st.CreateDevice(ctx, domain.Device{Name: "c-done", Address: "z"})
	campID, err := e.PlanCampaign(ctx, domain.UpdateCampaign{
		Name: "c", TargetVersion: target, BatchSize: 1,
	}, domain.TargetSelector{Devices: []int64{c1, c2, c3}})
	if err != nil {
		t.Fatal(err)
	}

	if err := e.RunCampaign(ctx, campID); err != nil {
		t.Fatalf("a fleet with nothing to install could not finish: %v", err)
	}
	if camp, _ := st.GetCampaign(ctx, campID); camp.State != domain.CampaignDone {
		t.Errorf("campaign state %s, want done", camp.State)
	}
	states := campaignStates(t, st, campID)
	for _, name := range []string{"a-ahead", "b-done", "c-done"} {
		if states[name] != domain.CDSkipped {
			t.Errorf("%s state = %s, want %s: both devices already satisfy the target",
				name, states[name], domain.CDSkipped)
		}
	}

	// The device sitting exactly ON the target is confirmed and must NOT be
	// counted: if at-target skips ever counted, every already-patched pinned
	// campaign would exit non-zero with nothing actually wrong. The one AHEAD
	// on another train is counted, because gonetik cannot tell whether a build
	// cut on a different line carries the pinned fix.
	out, err := e.CampaignTally(ctx, campID)
	if err != nil {
		t.Fatal(err)
	}
	if out.NotCovered != 1 {
		t.Errorf("tally = %+v, want NotCovered 1 of 3 skipped — the ahead device only. Counting the "+
			"two ON the target instead would make every already-patched pinned campaign exit "+
			"non-zero with nothing wrong", out)
	}
	if out.Skipped != 3 {
		t.Errorf("tally = %+v, want 3 skipped", out)
	}
}

// One build, spelled differently by the operator, the chain and the device,
// must satisfy every gate that asks about it — the canary proof, the pinned
// target check, and the post-reboot verification. Any one of them comparing raw
// strings freezes the fleet behind a device running exactly the right build.
func TestSpellingDifferencesDoNotFreezeTheFleet(t *testing.T) {
	const target = "7.24" // what the operator typed

	// Already on the target, reporting the short spelling.
	canary := &fakeFirmwareSession{
		fakeCampaignSession: fakeCampaignSession{
			fakeSession: fakeSession{version: target, uptime: 20 * time.Second},
			installed:   target, deviceChain: "stable",
		},
		target: target,
	}
	canaryDialer := &flakyDialer{session: canary}
	canary.dialer = canaryDialer

	// Behind, and its chain offers the SAME build spelled long — then the
	// device comes back from the reboot spelling it SHORT, the way
	// /system/resource does. The chain and the device are different RouterOS
	// endpoints, and this is the comparison that marks a device failed.
	needsIt := &fakeFirmwareSession{
		fakeCampaignSession: fakeCampaignSession{
			fakeSession: fakeSession{version: "7.24.0", uptime: 20 * time.Second},
			installed:   "7.23.1", deviceChain: "stable",
		},
		target:              "7.24.0",
		versionAfterInstall: strptr("7.24"),
	}
	needsItDialer := &flakyDialer{session: needsIt}
	needsIt.dialer = needsItDialer

	e, st := campaignTestEngine(t, &multiDialer{sessions: map[string]Dialer{
		"a-canary": canaryDialer, "b-needs-it": needsItDialer,
	}})
	ctx := context.Background()

	c1, _ := st.CreateDevice(ctx, domain.Device{Name: "a-canary", Address: "x"})
	c2, _ := st.CreateDevice(ctx, domain.Device{Name: "b-needs-it", Address: "y"})
	campID, err := e.PlanCampaign(ctx, domain.UpdateCampaign{
		Name: "c", TargetVersion: target, BatchSize: 1,
	}, domain.TargetSelector{Devices: []int64{c1, c2}})
	if err != nil {
		t.Fatal(err)
	}

	if err := e.RunCampaign(ctx, campID); err != nil {
		t.Fatalf("the same build spelled two ways stopped the rollout: %v", err)
	}
	// The canary proved "7.24"; the chain offered "7.24.0". Both the proof set
	// and the pinned-drift check have to see one build.
	if needsIt.installed != "7.24.0" {
		t.Errorf("wave 1 is still on %s: a canary running the exact pinned build did not count as "+
			"proof of it", needsIt.installed)
	}
	// And it was not failed for coming back with the short spelling.
	if reason := campaignDeviceError(t, st, campID, "b-needs-it"); reason != "" {
		t.Errorf("the device installed the right build and was failed anyway: %q", reason)
	}
	if got := campaignStates(t, st, campID)["b-needs-it"]; got != domain.CDOK {
		t.Errorf("wave 1 state = %s, want %s", got, domain.CDOK)
	}
}

// A target gonetik cannot read is refused where it is typed.
//
// It compares against nothing, so every device would be judged "not on this
// release line" and skipped: a campaign that reports complete having touched no
// router, with a per-device reason blaming the DEVICE. There is no campaign to
// run, and the only place that can say so honestly is creation.
func TestAnUnreadableTargetIsRefusedAtPlanTime(t *testing.T) {
	e, st := campaignTestEngine(t, &namedDialer{sessions: map[string]driver.Session{}})
	ctx := context.Background()
	id, _ := st.CreateDevice(ctx, domain.Device{Name: "r1", Address: "x"})

	for _, target := range []string{"v7.24.2", "7.24.2.1.1", "latest", "not a version"} {
		_, err := e.PlanCampaign(ctx, domain.UpdateCampaign{
			Name: "c", TargetVersion: target, BatchSize: 1,
		}, domain.TargetSelector{Devices: []int64{id}})
		if err == nil {
			t.Errorf("planned a campaign pinned to %q: it compares against nothing, so every device "+
				"is skipped and the campaign reports complete having patched none of them", target)
			continue
		}
		if !strings.Contains(err.Error(), target) {
			t.Errorf("the refusal does not quote what was typed: %v", err)
		}
	}

	// "At plan time" means nothing was persisted: a refusal that still leaves a
	// draft row behind gives `campaign list` an orphan and `campaign resume`
	// something to pick up.
	if camps, _, err := st.ListCampaignsPage(ctx, 50, 0); err != nil {
		t.Fatal(err)
	} else if len(camps) != 0 {
		t.Errorf("refused targets still left %d campaign(s) behind: %+v", len(camps), camps)
	}

	// And the ordinary spellings are still accepted, including the short form.
	for _, target := range []string{"7.24.2", "7.24", "6.49.21", "7.25beta3"} {
		if _, err := e.PlanCampaign(ctx, domain.UpdateCampaign{
			Name: "ok-" + target, TargetVersion: target, BatchSize: 1,
		}, domain.TargetSelector{Devices: []int64{id}}); err != nil {
			t.Errorf("refused a real RouterOS version %q: %v", target, err)
		}
	}
}

// The compliance report answers "is this device on the target", and it is what
// an operator reads before deciding to run a campaign at all. A fully patched
// fleet must not read as entirely non-compliant because the operator typed the
// build one way and the routers report it another.
func TestComplianceCountsOneBuildSpelledTwoWays(t *testing.T) {
	e, st := campaignTestEngine(t, &namedDialer{sessions: map[string]driver.Session{}})
	ctx := context.Background()

	for _, name := range []string{"r1", "r2", "r3"} {
		id, err := st.CreateDevice(ctx, domain.Device{Name: name, Address: "x"})
		if err != nil {
			t.Fatal(err)
		}
		// The routers report the short spelling.
		if err := st.UpdateDeviceFacts(ctx, id, domain.Device{OSVersion: "7.24"}); err != nil {
			t.Fatal(err)
		}
	}

	// The operator types the long one.
	rep, err := e.Compliance(ctx, "7.24.0")
	if err != nil {
		t.Fatal(err)
	}
	if rep.Compliant != 3 {
		t.Errorf("compliant = %d of %d: a fully patched fleet reported as unpatched sends an "+
			"operator to run a campaign that has nothing to do", rep.Compliant, rep.Total)
	}

	// And a genuinely behind fleet still reads as behind.
	if rep, err := e.Compliance(ctx, "7.25.0"); err != nil {
		t.Fatal(err)
	} else if rep.Compliant != 0 {
		t.Errorf("compliant = %d: devices on 7.24 are not on 7.25.0", rep.Compliant)
	}

	// A target nobody can parse must be refused, not answered 0/N: that reads
	// exactly like a genuinely unpatched fleet.
	if _, err := e.Compliance(ctx, "7.24..2"); err == nil {
		t.Error("compliance answered for a target it cannot parse, so a fully patched fleet reads " +
			"as entirely non-compliant and nothing says why")
	}

	// A device AHEAD of the target is not "on" it: compliance answers "is this
	// device running the build you named", not "is it at least that". Ahead on
	// the SAME train (7.24.3 against a target of 7.24) is the only shape that
	// discriminates — the campaign's at-or-past predicate calls it covered and
	// sameBuild does not, whereas a device on another train is "unrelated" to
	// both. Reusing the campaign's predicate here would report a fleet on
	// 7.25.1 as compliant with a pinned 7.24.2, a build MikroTik may never have
	// backported to that line.
	ahead, err := st.CreateDevice(ctx, domain.Device{Name: "r9", Address: "x"})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.UpdateDeviceFacts(ctx, ahead, domain.Device{OSVersion: "7.24.3"}); err != nil {
		t.Fatal(err)
	}
	rep, err = e.Compliance(ctx, "7.24")
	if err != nil {
		t.Fatal(err)
	}
	if rep.Total != 4 {
		t.Fatalf("total = %d, want 4: the fourth device did not land, so this case proves nothing",
			rep.Total)
	}
	if rep.Compliant != 3 {
		t.Errorf("compliant = %d of %d: 7.24.3 is not the build named, and compliance answers "+
			"\"is it running this\", not \"is it at least this\" — MikroTik may never have "+
			"backported the fix to a device sitting past it", rep.Compliant, rep.Total)
	}
}

// The soak gate compares what the device reports now against what its row says
// it came back on. Those are read from the same place, so they normally agree —
// but "normally" is not a guarantee, and this gate FAILS the device and freezes
// the whole campaign.
func TestSoakDriftToleratesTheOtherSpelling(t *testing.T) {
	// Reports the short spelling; the row records the long one.
	dev := &fakeCampaignSession{
		fakeSession: fakeSession{version: "7.24"},
		installed:   "7.24", deviceChain: "stable",
	}
	e, st := campaignTestEngine(t, &namedDialer{sessions: map[string]driver.Session{"r1": dev}})
	ctx := context.Background()

	id, _ := st.CreateDevice(ctx, domain.Device{Name: "r1", Address: "x"})
	campID, err := e.PlanCampaign(ctx, domain.UpdateCampaign{Name: "c", BatchSize: 1},
		domain.TargetSelector{Devices: []int64{id}})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetCampaignDevice(ctx, campID, id, domain.CDOK, "7.24.0", ""); err != nil {
		t.Fatal(err)
	}
	wave := []domain.CampaignDevice{{CampaignID: campID, DeviceID: id, Wave: 0}}

	if err := e.healthCheckWave(ctx, campID, wave); err != nil {
		t.Errorf("the soak gate called one build spelled two ways a drift, which fails the device "+
			"and freezes the campaign: %v", err)
	}

	// A real drift is still caught.
	if err := st.SetCampaignDevice(ctx, campID, id, domain.CDOK, "7.25.1", ""); err != nil {
		t.Fatal(err)
	}
	if err := e.healthCheckWave(ctx, campID, wave); err == nil {
		t.Error("a device that really did drift off its build passed the soak gate")
	}
}

// The tally must not report a confident zero when it could not read the
// campaign. Without the target, NotCovered counts nothing and a run that left
// routers unconfirmed reports a clean finish — the same swallow the tally's own
// per-device read is written to avoid.
func TestTallyRefusesToGuessWhenTheCampaignCannotBeRead(t *testing.T) {
	e, st := campaignTestEngine(t, &namedDialer{sessions: map[string]driver.Session{}})
	ctx := context.Background()

	id, _ := st.CreateDevice(ctx, domain.Device{Name: "r1", Address: "x"})
	campID, err := e.PlanCampaign(ctx, domain.UpdateCampaign{
		Name: "c", TargetVersion: "7.24.2", BatchSize: 1,
	}, domain.TargetSelector{Devices: []int64{id}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.CampaignTally(ctx, campID); err != nil {
		t.Fatalf("a readable campaign should tally: %v", err)
	}

	// A campaign it cannot read: without the target, NotCovered is 0 by
	// construction, so answering at all would be a confident wrong answer.
	if _, err := e.CampaignTally(ctx, 999999); err == nil {
		t.Error("tallied a campaign that does not exist and reported counts for it; without the " +
			"target, NotCovered is 0 by construction and a fleet left unconfirmed reads as clean")
	}
}

// capturingHandler keeps log records so a test can assert on an attribute's
// VALUE. strings.Contains on rendered output cannot: "not_confirmed=1" also
// matches a miscount of 10, and it fails on a pure rename of the key.
type capturingHandler struct {
	// The engine logs from its lease-renewal goroutine as well as from the
	// run, so this is written from more than one goroutine.
	mu      sync.Mutex
	records []slog.Record
}

func (h *capturingHandler) Enabled(context.Context, slog.Level) bool { return true }
func (h *capturingHandler) WithAttrs([]slog.Attr) slog.Handler       { return h }
func (h *capturingHandler) WithGroup(string) slog.Handler            { return h }
func (h *capturingHandler) Handle(_ context.Context, r slog.Record) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.records = append(h.records, r)
	return nil
}

// sawMessage reports whether this exact message was logged at this level.
//
// Pinning the sentence is normally the wrong anchor (see warnedWith), and it is
// deliberate here: once the store is dead there is no count or attribute to key
// on, and the question is which of two log lines the run reached. A reword has
// to update this test, which is the price of testing a path with no structural
// output at all.
func (h *capturingHandler) sawMessage(level slog.Level, msg string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, r := range h.records {
		if r.Level == level && r.Message == msg {
			return true
		}
	}
	return false
}

// warnedWith returns the named int attribute from the last WARNING carrying
// it. Deliberately not matched on the message: the operator needs the count
// and the severity, and pinning the sentence makes a reword a test failure.
func (h *capturingHandler) warnedWith(key string) (int64, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	var val int64
	var found bool
	for _, r := range h.records {
		if r.Level < slog.LevelWarn {
			continue
		}
		r.Attrs(func(a slog.Attr) bool {
			if a.Key == key {
				val, found = a.Value.Int64(), true
			}
			return true
		})
	}
	return val, found
}

// An abort that lands WHILE the campaign is running stops it before the next
// device is touched.
//
// The abort is written from inside wave 0's own update check, so the campaign
// was already past RunCampaign's entry guard when it happened: the only thing
// that can stop wave 1 is the cooperative check between devices. A test that
// aborts before the run starts proves the entry guard instead, which is a
// different line and was never the one at risk.
func TestAnAbortStopsTheRolloutBeforeTheNextWave(t *testing.T) {
	canary := &fakeFirmwareSession{
		fakeCampaignSession: fakeCampaignSession{
			fakeSession: fakeSession{version: "7.24.2", uptime: 20 * time.Second},
			installed:   "7.23.1", deviceChain: "stable",
		},
		target: "7.24.2",
	}
	canaryDialer := &flakyDialer{session: canary}
	canary.dialer = canaryDialer
	rest := &fakeFirmwareSession{
		fakeCampaignSession: fakeCampaignSession{
			fakeSession: fakeSession{version: "7.24.2", uptime: 20 * time.Second},
			installed:   "7.23.1", deviceChain: "stable",
		},
		target: "7.24.2",
	}
	restDialer := &flakyDialer{session: rest}
	rest.dialer = restDialer

	e, st := campaignTestEngine(t, &multiDialer{sessions: map[string]Dialer{
		"a-canary": canaryDialer, "b-rest": restDialer,
	}})
	ctx := context.Background()

	c1, _ := st.CreateDevice(ctx, domain.Device{Name: "a-canary", Address: "x"})
	c2, _ := st.CreateDevice(ctx, domain.Device{Name: "b-rest", Address: "y"})
	campID, err := e.PlanCampaign(ctx, domain.UpdateCampaign{Name: "c", BatchSize: 1},
		domain.TargetSelector{Devices: []int64{c1, c2}})
	if err != nil {
		t.Fatal(err)
	}

	// The operator aborts mid-rollout: the canary is being checked right now.
	canary.onCheck = func() {
		if _, err := st.AbortCampaign(ctx, campID); err != nil {
			t.Errorf("abort mid-run: %v", err)
		}
	}

	err = e.RunCampaign(ctx, campID)
	if err == nil {
		t.Fatal("an abort mid-rollout did not stop the run")
	}
	if !strings.Contains(err.Error(), "aborted") {
		t.Errorf("run ended with %q, want an abort — a freeze here would mean the campaign "+
			"was stopped by something other than the operator's stop control", err)
	}
	if rest.checks != 0 {
		t.Errorf("wave 1 device was checked %d times after the operator aborted; the campaign "+
			"must not touch another device once the abort is readable", rest.checks)
	}
	if rest.installs != 0 || rest.installed != "7.23.1" {
		t.Errorf("wave 1 installed %s after the operator aborted", rest.installed)
	}
}

// A campaign that finished but could not be recorded as done says so, and does
// not promise a re-run it cannot make safe.
//
// The store is closed from inside the LAST device's update check. Every store
// touch after that point inside the device loop is warn-only, so the rollout
// runs to the end and the `done` write is the first CHECKED store call to
// fail — which is the only reason this fixture reaches the code under test.
//
// It also means that device's own result write was lost, so the rows cannot
// confirm the fleet is finished. That is the cautious branch, and the one an
// operator must get here: re-running would dial that device again.
func TestACampaignThatCouldNotBeRecordedAsDoneSaysSo(t *testing.T) {
	newDev := func() *fakeFirmwareSession {
		f := &fakeFirmwareSession{
			fakeCampaignSession: fakeCampaignSession{
				fakeSession: fakeSession{version: "7.24.2", uptime: 20 * time.Second},
				installed:   "7.23.1", deviceChain: "stable",
			},
			target: "7.24.2",
		}
		f.dialer = &flakyDialer{session: f}
		return f
	}
	canary, last := newDev(), newDev()

	e, st := campaignTestEngine(t, &multiDialer{sessions: map[string]Dialer{
		"a-canary": canary.dialer, "b-last": last.dialer,
	}})
	ctx := context.Background()

	var ids []int64
	for _, name := range []string{"a-canary", "b-last"} {
		id, err := st.CreateDevice(ctx, domain.Device{Name: name, Address: "x"})
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	campID, err := e.PlanCampaign(ctx, domain.UpdateCampaign{Name: "c", BatchSize: 1},
		domain.TargetSelector{Devices: ids})
	if err != nil {
		t.Fatal(err)
	}

	campaignLog := &capturingHandler{}
	e.Logger = slog.New(campaignLog)

	// Close the store once the final device is under way: the rollout finishes,
	// and the `done` write is the next thing to touch the store.
	last.onCheck = func() { st.Close() }

	err = e.RunCampaign(ctx, campID)
	if err == nil {
		t.Fatal("the run reported success though the campaign was never recorded as done; the row " +
			"still says it is running and nothing anywhere says the fleet finished")
	}
	if !errors.Is(err, ErrDeviceResultsUnconfirmed) {
		t.Errorf("the run ended with %q. This device's own result write went down with the store, "+
			"so the counts are NOT complete and a caller must not print them as a total", err)
	}
	if errors.Is(err, ErrFinishNotRecorded) {
		t.Errorf("the run also claimed every device result was recorded, which is what made the "+
			"CLI print a total that drops a router: %q", err)
	}
	// The cautious branch, because this device's result went down with the
	// store. Promising a harmless re-run here would send an operator to dial
	// and possibly re-install a router that is already on the new build.
	if !strings.Contains(err.Error(), "re-running would dial that device") {
		t.Errorf("the error promises a safe re-run it cannot make safe: %v", err)
	}
	if strings.Contains(err.Error(), "touches no device") {
		t.Errorf("the error claims a re-run is harmless while a device result is unrecorded: %v", err)
	}
	// The log side, which is what an operator tailing the service sees — the
	// returned error only reaches the one caller.
	if !campaignLog.sawMessage(slog.LevelError, "campaign finished but could not be recorded as done") {
		t.Error("nothing was logged about the failed `done` write, so a service run leaves no trace " +
			"of a campaign whose row still says it is running")
	}
	// And the run still reached its completion report. Returning on the failed
	// write would be the easy shape and the wrong one: an operator needs to
	// know what happened to the fleet, and on an API, web UI or MCP run the log
	// is the only place it is said. With the store gone the report degrades to
	// this warning instead of the counts, which is the honest output here.
	if !campaignLog.sawMessage(slog.LevelWarn, "campaign complete, but its per-device results could not be read") {
		t.Error("the run returned on the failed `done` write without reporting anything, so an " +
			"operator is told the write failed and nothing about the fleet it just walked")
	}
}

// The recovery advice a failed `done` write prints is decided from the device
// rows, and only one of its branches is reachable with a dead store — so the
// decision is pinned directly.
//
// The branch that matters is the cautious one. The per-device writes are
// warn-only, so the store failure that loses `done` can lose a device result
// too; that device is not ok or skipped, a re-run picks it up, and on the
// unattended reboot path that means dialling and possibly re-installing a
// router that is already on the new build.
func TestCompletionErrorOnlyPromisesASafeReRunWhenTheRowsShowOne(t *testing.T) {
	const id = 7
	done := []domain.CampaignDevice{
		{State: domain.CDOK, ToVersion: "7.24.2"},
		{State: domain.CDSkipped, ToVersion: "7.24.2"},
	}
	// Mid-flight: the device finished, but the write that would have said so
	// went to the same store that refused `done`.
	unrecorded := []domain.CampaignDevice{
		{State: domain.CDOK, ToVersion: "7.24.2"},
		{State: domain.CDVerifying, ToVersion: ""},
	}
	storeErr := errors.New("database is locked")

	if err := completionError(id, nil, done, true); err != nil {
		t.Errorf("a recorded finish returned %v, want nil", err)
	}

	safe := completionError(id, storeErr, done, true)
	if safe == nil || !errors.Is(safe, ErrFinishNotRecorded) {
		t.Fatalf("every row final = %v, want an ErrFinishNotRecorded", safe)
	}
	// A caller printing per-device counts keys on this: the counts are complete
	// only in this branch.
	if errors.Is(safe, ErrDeviceResultsUnconfirmed) {
		t.Errorf("the safe branch also matches the unconfirmed sentinel, so a caller cannot tell "+
			"complete counts from counts missing a device: %v", safe)
	}
	// With --confirm: without it `campaign run` prints the preview and returns,
	// so an operator following the advice verbatim records nothing.
	if !strings.Contains(safe.Error(), "gonetik update campaign run 7 --confirm") {
		t.Errorf("the safe branch does not name the command that actually records the finish: %v", safe)
	}
	if !errors.Is(safe, storeErr) {
		t.Errorf("the store's own error was dropped, so nothing says why: %v", safe)
	}

	// A declined write is a different CAUSE with the same two row states. The
	// sentinel must follow the rows, not the cause: deciding it from the cause
	// is what put the dropped-router tally back in.
	declined := fmt.Errorf("%w: campaign 7 would not move to done", ErrCampaignStateDeclined)
	for _, tc := range []struct {
		name     string
		rows     []domain.CampaignDevice
		complete bool
	}{
		{"declined, every row final", done, true},
		{"declined, a device result lost", unrecorded, false},
	} {
		got := completionError(id, declined, tc.rows, true)
		wantSentinel, otherSentinel := ErrFinishNotRecorded, ErrDeviceResultsUnconfirmed
		if !tc.complete {
			wantSentinel, otherSentinel = ErrDeviceResultsUnconfirmed, ErrFinishNotRecorded
		}
		if !errors.Is(got, wantSentinel) {
			t.Errorf("%s = %v, want %v — the sentinel says whether the counts may be printed as a "+
				"total, which is a fact about the rows and not about why the write failed",
				tc.name, got, wantSentinel)
		}
		if errors.Is(got, otherSentinel) {
			t.Errorf("%s also matches %v, so a caller cannot tell complete counts from counts "+
				"missing a device: %v", tc.name, otherSentinel, got)
		}
		// The advice still follows the cause: re-running is refused for an
		// aborted campaign, so it must not be offered in either row state.
		if !strings.Contains(got.Error(), "aborted or removed") {
			t.Errorf("%s does not say the campaign was aborted: %v", tc.name, got)
		}
		if strings.Contains(got.Error(), "touches no device") {
			t.Errorf("%s tells the operator to re-run, which the entry guard refuses for an "+
				"aborted campaign: %v", tc.name, got)
		}
	}

	for _, tc := range []struct {
		name     string
		rows     []domain.CampaignDevice
		rowsRead bool
	}{
		{"a device result was lost", unrecorded, true},
		{"the rows could not be read at all", nil, false},
	} {
		got := completionError(id, storeErr, tc.rows, tc.rowsRead)
		if got == nil {
			t.Fatalf("%s returned nil", tc.name)
		}
		if strings.Contains(got.Error(), "touches no device") {
			t.Errorf("%s: promised a harmless re-run, which would dial a device whose result is "+
				"unrecorded and may install and reboot it again: %v", tc.name, got)
		}
		if !strings.Contains(got.Error(), "re-running would dial that device") {
			t.Errorf("%s: does not warn that a re-run acts on that device: %v", tc.name, got)
		}
		// The distinction the CLI acts on: these counts are NOT complete, so a
		// caller must not print them as a total.
		if !errors.Is(got, ErrDeviceResultsUnconfirmed) {
			t.Errorf("%s: does not carry the unconfirmed sentinel, so a caller prints a total that "+
				"silently drops the device whose result was lost: %v", tc.name, got)
		}
		if errors.Is(got, ErrFinishNotRecorded) {
			t.Errorf("%s: also matches the complete-counts sentinel, which is what made the CLI "+
				"print a 'complete' tally for a fleet with a device in no category: %v", tc.name, got)
		}
		if !strings.Contains(got.Error(), "gonetik update campaign status 7") {
			t.Errorf("%s: does not name the command that shows what happened: %v", tc.name, got)
		}
	}
}

// campaignDeviceDone is the rule the wave loop picks work from, so the advice
// above and the loop cannot disagree about what "finished" means.
func TestCampaignDeviceDoneMatchesWhatARunLeavesAlone(t *testing.T) {
	for _, st := range []domain.CampaignDeviceState{domain.CDOK, domain.CDSkipped} {
		if !campaignDeviceDone(domain.CampaignDevice{State: st}) {
			t.Errorf("%s is a finished device, but a run would pick it up again", st)
		}
	}
	for _, st := range []domain.CampaignDeviceState{
		domain.CDPending, domain.CDFailed, domain.CDPreBackup,
		domain.CDInstalling, domain.CDVerifying, domain.CDFirmware,
	} {
		if campaignDeviceDone(domain.CampaignDevice{State: st}) {
			t.Errorf("%s would be called finished, so an operator could be told a re-run touches "+
				"no device when it would dial and possibly reboot this one", st)
		}
	}
}

// An abort landing in the last moments of a run is not reported as a success.
//
// The finish write is an UPDATE that excludes aborted rows, and a statement
// matching nothing is not an error. So the abort lands after the final device's
// stop check, the run falls through to the finish, the UPDATE quietly matches
// zero rows, and without the applied flag the run would return nil and the CLI
// would print "complete" and exit 0 over a campaign whose row says aborted.
//
// The advice matters as much as the detection: re-running is the usual remedy
// for an unrecorded finish and it CANNOT work here, because RunCampaign refuses
// an aborted campaign at its entry guard.
func TestAnAbortThatWinsTheRaceIsNotReportedAsASuccess(t *testing.T) {
	newDev := func() *fakeFirmwareSession {
		f := &fakeFirmwareSession{
			fakeCampaignSession: fakeCampaignSession{
				fakeSession: fakeSession{version: "7.24.2", uptime: 20 * time.Second},
				installed:   "7.23.1", deviceChain: "stable",
			},
			target: "7.24.2",
		}
		f.dialer = &flakyDialer{session: f}
		return f
	}
	canary, last := newDev(), newDev()

	e, st := campaignTestEngine(t, &multiDialer{sessions: map[string]Dialer{
		"a-canary": canary.dialer, "b-last": last.dialer,
	}})
	ctx := context.Background()

	var ids []int64
	for _, name := range []string{"a-canary", "b-last"} {
		id, err := st.CreateDevice(ctx, domain.Device{Name: name, Address: "x"})
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	campID, err := e.PlanCampaign(ctx, domain.UpdateCampaign{Name: "c", BatchSize: 1},
		domain.TargetSelector{Devices: ids})
	if err != nil {
		t.Fatal(err)
	}

	// The abort lands while the LAST device is checked — past its own stop
	// check, so the run finishes the device and reaches the finish write.
	last.onCheck = func() {
		if _, err := st.AbortCampaign(ctx, campID); err != nil {
			t.Errorf("abort: %v", err)
		}
	}

	err = e.RunCampaign(ctx, campID)
	if err == nil {
		t.Fatal("the run reported success over a campaign the store never marked done; its row " +
			"says aborted and the operator is told it completed")
	}
	if !errors.Is(err, ErrFinishNotRecorded) {
		t.Errorf("the run ended with %q; every device WAS recorded here, so a caller should still "+
			"print the counts", err)
	}
	// The remedy has to be one that works. `campaign run` is refused for an
	// aborted campaign, so promising it would send the operator in a circle.
	if strings.Contains(err.Error(), "re-running touches no device") {
		t.Errorf("the error tells the operator to re-run, which the entry guard refuses for an "+
			"aborted campaign: %v", err)
	}
	if !strings.Contains(err.Error(), "aborted or removed") {
		t.Errorf("the error does not say the campaign was aborted, which is the whole reason the "+
			"finish could not be recorded: %v", err)
	}
	c, err := st.GetCampaign(ctx, campID)
	if err != nil {
		t.Fatal(err)
	}
	if c.State != domain.CampaignAborted {
		t.Errorf("campaign state = %s, want the operator's abort to have stood", c.State)
	}
}

// The finish write survives a context cancelled during the run.
//
// freeze() writes with a cancellation-immune context because a stop arriving
// mid-run must not lose the state it is recording; the finish write is the same
// kind of write, and on the cancellable context it would leave the row saying a
// completed campaign is still running.
//
// What this DOES exercise: the cancel lands inside the last device's update
// check, and every store write after that point is already cancellation-immune,
// so the run reaches the finish write with a dead ctx. What it does NOT
// exercise is a real driver, which would notice the cancelled context during
// the reboot wait and fail the device instead — the fakes ignore ctx. So this
// pins the WithoutCancel line, not the whole shutdown story.
func TestAFinishIsRecordedEvenWhenTheRunIsCancelledAtTheEnd(t *testing.T) {
	newDev := func() *fakeFirmwareSession {
		f := &fakeFirmwareSession{
			fakeCampaignSession: fakeCampaignSession{
				fakeSession: fakeSession{version: "7.24.2", uptime: 20 * time.Second},
				installed:   "7.23.1", deviceChain: "stable",
			},
			target: "7.24.2",
		}
		f.dialer = &flakyDialer{session: f}
		return f
	}
	canary, last := newDev(), newDev()

	e, st := campaignTestEngine(t, &multiDialer{sessions: map[string]Dialer{
		"a-canary": canary.dialer, "b-last": last.dialer,
	}})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var ids []int64
	for _, name := range []string{"a-canary", "b-last"} {
		id, err := st.CreateDevice(ctx, domain.Device{Name: name, Address: "x"})
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	campID, err := e.PlanCampaign(ctx, domain.UpdateCampaign{Name: "c", BatchSize: 1},
		domain.TargetSelector{Devices: ids})
	if err != nil {
		t.Fatal(err)
	}

	// Shutdown lands while the LAST device is being checked, so the rollout
	// completes and the finish write is the first thing to face a dead context.
	last.onCheck = cancel

	if err := e.RunCampaign(ctx, campID); err != nil {
		t.Errorf("the run reported %v for a campaign that finished every device", err)
	}
	// Read with a live context: the question is what was written, not what this
	// test can still read.
	c, err := st.GetCampaign(context.Background(), campID)
	if err != nil {
		t.Fatal(err)
	}
	if c.State != domain.CampaignDone {
		t.Errorf("campaign state = %s, want %s: the finish was lost to the cancellation, so the row "+
			"says a completed campaign is still running", c.State, domain.CampaignDone)
	}
}

// A freeze the store refused must not be reported as a freeze.
//
// The unreadable-campaign path freezes BECAUSE the store just failed a read,
// so the write that records "paused" is the one most likely to fail too. If it
// does, the row still says rolling and `campaign resume` refuses it
// (ResumeCampaign accepts paused only) — so the error has to say the campaign
// needs a hand rather than promising a resume that will not work.
func TestAFreezeTheStoreRefusedDoesNotClaimTheCampaignIsResumable(t *testing.T) {
	canary := &fakeFirmwareSession{
		fakeCampaignSession: fakeCampaignSession{
			fakeSession: fakeSession{version: "7.24.2", uptime: 20 * time.Second},
			installed:   "7.23.1", deviceChain: "stable",
		},
		target: "7.24.2",
	}
	canaryDialer := &flakyDialer{session: canary}
	canary.dialer = canaryDialer
	rest := &fakeFirmwareSession{
		fakeCampaignSession: fakeCampaignSession{
			fakeSession: fakeSession{version: "7.24.2", uptime: 20 * time.Second},
			installed:   "7.23.1", deviceChain: "stable",
		},
		target: "7.24.2",
	}
	restDialer := &flakyDialer{session: rest}
	rest.dialer = restDialer

	e, st := campaignTestEngine(t, &multiDialer{sessions: map[string]Dialer{
		"a-canary": canaryDialer, "b-rest": restDialer,
	}})
	ctx := context.Background()

	c1, _ := st.CreateDevice(ctx, domain.Device{Name: "a-canary", Address: "x"})
	c2, _ := st.CreateDevice(ctx, domain.Device{Name: "b-rest", Address: "y"})
	campID, err := e.PlanCampaign(ctx, domain.UpdateCampaign{Name: "c", BatchSize: 1},
		domain.TargetSelector{Devices: []int64{c1, c2}})
	if err != nil {
		t.Fatal(err)
	}

	// The store is gone: the read that asks "did the operator abort?" fails,
	// and so does the write that would record the freeze.
	canary.onCheck = func() { st.Close() }

	err = e.RunCampaign(ctx, campID)
	if err == nil {
		t.Fatal("the run reported success with a store that had stopped answering")
	}
	// The distinction the operator acts on: "frozen" means run `campaign
	// resume`, and that is false here.
	if strings.Contains(err.Error(), "frozen:") {
		t.Errorf("the run reported a plain freeze, so the operator is told to run `campaign "+
			"resume` on a campaign whose row still says rolling: %v", err)
	}
	if !strings.Contains(err.Error(), "could not be recorded") {
		t.Errorf("the error does not say the freeze itself failed to record, which is the only "+
			"way the operator learns the campaign needs a manual state edit: %v", err)
	}
	if rest.checks != 0 {
		t.Errorf("wave 1 device was checked %d times after the store stopped answering", rest.checks)
	}
}

// A campaign whose own store stops answering does not keep rebooting routers.
//
// This is the half TestStopFromRead can only pin as a pure decision: that the
// wave loop consults it, and that an unreadable campaign ends the run rather
// than continuing on the assumption nobody aborted.
//
// The store is closed while the FIRST device of wave 1 is checked, not during
// the canary: a canary-time close is caught by the evidence gate instead, and
// stopping for that reason proves nothing about this one. By here the evidence
// gate has passed, so the next thing to consult the store is the per-device
// abort check.
func TestAnUnreadableCampaignStopsTheRolloutInsteadOfAssumingConsent(t *testing.T) {
	newDev := func() *fakeFirmwareSession {
		f := &fakeFirmwareSession{
			fakeCampaignSession: fakeCampaignSession{
				fakeSession: fakeSession{version: "7.24.2", uptime: 20 * time.Second},
				installed:   "7.23.1", deviceChain: "stable",
			},
			target: "7.24.2",
		}
		f.dialer = &flakyDialer{session: f}
		return f
	}
	canary, first, second := newDev(), newDev(), newDev()

	e, st := campaignTestEngine(t, &multiDialer{sessions: map[string]Dialer{
		"a-canary": canary.dialer, "b-first": first.dialer, "c-second": second.dialer,
	}})
	ctx := context.Background()

	var ids []int64
	for _, name := range []string{"a-canary", "b-first", "c-second"} {
		id, err := st.CreateDevice(ctx, domain.Device{Name: name, Address: "x"})
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	campID, err := e.PlanCampaign(ctx, domain.UpdateCampaign{Name: "c", BatchSize: 2},
		domain.TargetSelector{Devices: ids})
	if err != nil {
		t.Fatal(err)
	}

	// The store goes away under the running campaign.
	first.onCheck = func() { st.Close() }

	err = e.RunCampaign(ctx, campID)
	if err == nil {
		t.Fatal("a campaign that could not be read kept going; an unknown abort state is not consent")
	}
	// WHICH failure stopped it matters. With a dead store everything downstream
	// fails too, so "the run returned an error" would also hold if the abort
	// check waved it through and something else happened to break. Only this
	// says the campaign stopped because it could not read its own state.
	if !strings.Contains(err.Error(), "could not read whether the campaign was aborted") {
		t.Errorf("the run stopped with %q; that is some other failure downstream, so nothing here "+
			"proves an unreadable campaign is refused rather than treated as consent", err)
	}
	if first.checks == 0 {
		t.Fatalf("the campaign never reached wave 1, so the store was still readable at every " +
			"abort check and this case proves nothing")
	}
	if second.checks != 0 || second.installs != 0 {
		t.Errorf("the next device was checked %d times and installed %d times after the campaign "+
			"became unreadable", second.checks, second.installs)
	}
}

// An abort stops the rollout before the next device in the SAME wave, not
// merely before the next wave.
//
// Wave 0 is a single implicit canary, so a two-device campaign only ever
// exercises the check between waves: a wave has to hold two devices for the
// per-device check to be the one that discriminates. Here the abort lands
// while the first device of wave 1 is being checked, so the wave-level check
// has already passed and only the check inside the device loop is left.
func TestAnAbortStopsTheRolloutBeforeTheNextDeviceInTheSameWave(t *testing.T) {
	newDev := func() *fakeFirmwareSession {
		f := &fakeFirmwareSession{
			fakeCampaignSession: fakeCampaignSession{
				fakeSession: fakeSession{version: "7.24.2", uptime: 20 * time.Second},
				installed:   "7.23.1", deviceChain: "stable",
			},
			target: "7.24.2",
		}
		f.dialer = &flakyDialer{session: f}
		return f
	}
	canary, first, second := newDev(), newDev(), newDev()

	e, st := campaignTestEngine(t, &multiDialer{sessions: map[string]Dialer{
		"a-canary": canary.dialer, "b-first": first.dialer, "c-second": second.dialer,
	}})
	ctx := context.Background()

	var ids []int64
	for _, name := range []string{"a-canary", "b-first", "c-second"} {
		id, err := st.CreateDevice(ctx, domain.Device{Name: name, Address: "x"})
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	// BatchSize 2 puts b-first and c-second in one wave behind the canary.
	campID, err := e.PlanCampaign(ctx, domain.UpdateCampaign{Name: "c", BatchSize: 2},
		domain.TargetSelector{Devices: ids})
	if err != nil {
		t.Fatal(err)
	}

	// The operator aborts while the first device of wave 1 is being checked.
	first.onCheck = func() {
		if _, err := st.AbortCampaign(ctx, campID); err != nil {
			t.Errorf("abort mid-wave: %v", err)
		}
	}

	err = e.RunCampaign(ctx, campID)
	if err == nil {
		t.Fatal("an abort mid-wave did not stop the run")
	}
	if !strings.Contains(err.Error(), "aborted") {
		t.Errorf("run ended with %q, want an abort", err)
	}
	if canary.checks == 0 || first.checks == 0 {
		t.Fatalf("the campaign did not reach wave 1 (canary checks %d, first checks %d), so this "+
			"case proves nothing about the per-device check", canary.checks, first.checks)
	}
	if second.checks != 0 || second.installs != 0 {
		t.Errorf("the second device of the wave was checked %d times after the operator aborted; "+
			"the campaign must stop between devices, not only between waves", second.checks)
	}
}

// Only NotCovered needs the campaign's target; every other count must survive
// without one.
//
// This is the pure half. That RunCampaign reaches it with the campaign it
// already holds — rather than spending a second read that can fail and take
// the whole report with it — is pinned by the engine tests above, which assert
// the warning reaches the log.
func TestTallyRowsNeedsATargetOnlyForNotCovered(t *testing.T) {
	// tallyRows is what RunCampaign uses, with the campaign it already holds.
	rows := []domain.CampaignDevice{
		{State: domain.CDOK, ToVersion: "7.24.2"},
		{State: domain.CDSkipped, ToVersion: ""},        // unread
		{State: domain.CDSkipped, ToVersion: "6.49.21"}, // another line
		{State: domain.CDSkipped, ToVersion: "7.24.2"},  // already at target
	}
	out := tallyRows(rows, "7.24.2")
	if out.OK != 1 || out.Skipped != 3 {
		t.Fatalf("tally = %+v, want 1 upgraded and 3 skipped", out)
	}
	if out.Unread != 1 {
		t.Errorf("tally = %+v, want Unread 1 — the row with no version", out)
	}
	if out.NotCovered != 1 {
		t.Errorf("tally = %+v, want NotCovered 1 — the 6.49 row only, not the one on the target", out)
	}

	// Without a target, the categories that never needed one still count.
	out = tallyRows(rows, "")
	if out.Unread != 1 || out.OK != 1 || out.Skipped != 3 {
		t.Errorf("tally = %+v: Unread and the counts do not need a target", out)
	}
	if out.NotCovered != 0 {
		t.Errorf("tally = %+v: nothing to be short of without a pin", out)
	}
}

// Whether to keep rebooting routers is decided from a read that can fail, so
// each answer is pinned directly here. The engine tests above drive the two
// that reach production: an abort mid-rollout, and a store that stopped
// answering.
func TestStopFromRead(t *testing.T) {
	running := domain.UpdateCampaign{State: domain.CampaignRolling}
	if got := stopFromRead(running, nil); got != keepGoing {
		t.Errorf("a running campaign = %v, want keepGoing", got)
	}
	if got := stopFromRead(domain.UpdateCampaign{State: domain.CampaignAborted}, nil); got != stopAborted {
		t.Errorf("an aborted campaign = %v, want stopAborted", got)
	}
	// The one that matters: unknown is not permission.
	if got := stopFromRead(running, errors.New("database is locked")); got != stopUnreadable {
		t.Errorf("a failed read = %v, want stopUnreadable — answering keepGoing turns the operator's "+
			"stop control into consent, and the next wave reboots", got)
	}
	// Even if the row that came back looks abortable, a failed read is a failed
	// read: the value is not to be trusted.
	if got := stopFromRead(domain.UpdateCampaign{State: domain.CampaignAborted},
		errors.New("database is locked")); got != stopUnreadable {
		t.Errorf("a failed read with a populated row = %v, want stopUnreadable", got)
	}
}
