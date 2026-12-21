package jobs

import (
	"context"
	"errors"

	"log/slog"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/driver"
	"github.com/BlackVS/gonetik/internal/notify"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
)

// fakeSession implements driver.Session + ConfigExporter with fixed output.
type fakeSession struct {
	export  string
	version string
	uptime  time.Duration
	delay   time.Duration
	active  *atomic.Int32 // tracks concurrent sessions per device set
	peak    *atomic.Int32
}

func (f *fakeSession) Close() error { return nil }
func (f *fakeSession) Facts(context.Context) (driver.Facts, error) {
	return driver.Facts{OSVersion: f.version, Board: "TEST", Arch: "x86_64", Identity: "fake", Uptime: f.uptime}, nil
}
func (f *fakeSession) Run(context.Context, string) (string, error) { return "", nil }
func (f *fakeSession) Export(ctx context.Context, _ bool) (string, error) {
	if f.active != nil {
		n := f.active.Add(1)
		if p := f.peak.Load(); n > p {
			f.peak.Store(n)
		}
		defer f.active.Add(-1)
	}
	select {
	case <-time.After(f.delay):
	case <-ctx.Done():
		return "", ctx.Err()
	}
	return f.export, nil
}

type fakeDialer struct {
	session driver.Session
	fails   bool
}

func (d *fakeDialer) Dial(context.Context, domain.Device) (driver.Session, error) {
	if d.fails {
		return nil, context.DeadlineExceeded
	}
	return d.session, nil
}

type captureNotify struct{ events []notify.Event }

func (c *captureNotify) Notify(_ context.Context, e notify.Event) error {
	c.events = append(c.events, e)
	return nil
}

func testEngine(t *testing.T, d Dialer, n notify.Notifier) (*Engine, *sqlite.Store) {
	t.Helper()
	st, err := sqlite.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	e := New(st, d, n, slog.New(slog.DiscardHandler), 4)
	configureTestModules(e)
	return e, st
}

const exportV1 = "/ip pool\nadd name=a ranges=10.0.0.1-10.0.0.9\n"
const exportV2 = "/ip pool\nadd name=a ranges=10.0.0.1-10.0.0.99\n"

func TestForwarderScheduleEdition(t *testing.T) {
	e, _ := testEngine(t, nil, nil)
	_, registered := e.tasks[domain.JobDNSForwarders]
	if registered != (DNSProbeLimit > 1) || (e.CheckJobCapability(domain.JobDNSForwarders) == nil) != registered {
		t.Fatal("inconsistent DNS scheduling support")
	}
}
func TestBackupFirstChangedUnchanged(t *testing.T) {
	fs := &fakeSession{export: exportV1, version: "7.23.1"}
	cap := &captureNotify{}
	e, st := testEngine(t, &fakeDialer{session: fs}, cap)
	ctx := context.Background()
	id, _ := st.CreateDevice(ctx, domain.Device{Name: "r1", Address: "x"})
	dev, _ := st.GetDevice(ctx, id)

	// First backup: stored, no notification.
	res, err := e.BackupDevice(ctx, dev, false, domain.ReasonManual, 0)
	if err != nil {
		t.Fatal(err)
	}
	if !res.First || res.SnapshotID == 0 || len(cap.events) != 0 {
		t.Fatalf("first: %+v events=%d", res, len(cap.events))
	}

	// Same state (args shuffled the RouterOS way): unchanged, nothing stored.
	fs.export = "/ip pool\nadd ranges=10.0.0.1-10.0.0.9 name=a\n"
	res, err = e.BackupDevice(ctx, dev, false, domain.ReasonManual, 0)
	if err != nil {
		t.Fatal(err)
	}
	if res.Changed || res.First || res.SnapshotID != 0 {
		t.Fatalf("shuffled unchanged: %+v", res)
	}
	if snaps, _ := st.ListSnapshots(ctx, id, 0); len(snaps) != 1 {
		t.Fatalf("snapshots stored: %d, want 1", len(snaps))
	}

	// Real change: stored + notified with a diff naming the section.
	fs.export = exportV2
	res, err = e.BackupDevice(ctx, dev, false, domain.ReasonManual, 0)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Changed || res.SnapshotID == 0 {
		t.Fatalf("changed: %+v", res)
	}
	if len(cap.events) != 1 || cap.events[0].Type != "config_changed" ||
		!strings.Contains(cap.events[0].Diff, "/ip pool") {
		t.Fatalf("notification: %+v", cap.events)
	}
	// Facts refreshed along the way.
	dev, _ = st.GetDevice(ctx, id)
	if dev.OSVersion != "7.23.1" || dev.Status != domain.StatusUp {
		t.Fatalf("facts not refreshed: %+v", dev)
	}
}

// TestBackupDeviceDialFailureIsClassified is a regression test for
// inconsistent HTTP status mapping in the API layer: a dial failure must be
// classifiable via errors.Is(err, ErrDeviceUnreachable) so callers (the REST
// API) can map it to 502 Bad Gateway instead of conflating it with a
// bad-input or storage error, even after BackupDevice wraps it in more
// context via fmt.Errorf("...: %w", err).
func TestBackupDeviceDialFailureIsClassified(t *testing.T) {
	e, st := testEngine(t, &fakeDialer{fails: true}, nil)
	ctx := context.Background()
	id, _ := st.CreateDevice(ctx, domain.Device{Name: "r1", Address: "x"})
	dev, _ := st.GetDevice(ctx, id)

	_, err := e.BackupDevice(ctx, dev, false, domain.ReasonManual, 0)
	if err == nil {
		t.Fatal("expected an error from a failing dialer")
	}
	if !errors.Is(err, ErrDeviceUnreachable) {
		t.Fatalf("error does not wrap ErrDeviceUnreachable: %v", err)
	}
}

// TestBackupDeviceBlockedByAnotherProcess is a regression test for the
// cross-process locking gap: previously, only ApplyChange/RunCampaign
// claimed a device at all, and only in-memory — so a direct call to
// BackupDevice (what the CLI's "backup run", the REST API's enqueueBackup,
// and MCP's config-backup tool all ultimately reach) had no protection
// whatsoever, in-process or cross-process. BackupDevice must now itself
// refuse to proceed while a different gonetik process (here: a second
// Engine sharing the same database) holds the device.
func TestBackupDeviceBlockedByAnotherProcess(t *testing.T) {
	e1, st := testEngine(t, &fakeDialer{session: &fakeSession{export: exportV1, version: "7"}}, nil)
	e2 := New(st, &fakeDialer{session: &fakeSession{export: exportV1, version: "7"}}, nil, slog.New(slog.DiscardHandler), 4)
	ctx := context.Background()
	devID, err := st.CreateDevice(ctx, domain.Device{Name: "r1", Address: "x"})
	if err != nil {
		t.Fatal(err)
	}
	dev, _ := st.GetDevice(ctx, devID)

	if !e1.claimDeviceNow(ctx, devID) {
		t.Fatal("e1's claim failed")
	}
	defer e1.releaseDeviceFull(ctx, devID)

	shortCtx, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
	defer cancel()
	if _, err := e2.BackupDevice(shortCtx, dev, false, domain.ReasonManual, 0); err == nil {
		t.Fatal("e2's BackupDevice should have been blocked by e1's cross-process lease")
	}
}

func TestQueuePerDeviceSerialization(t *testing.T) {
	var active, peak atomic.Int32
	fs := &fakeSession{export: exportV1, version: "7.23.1", delay: 120 * time.Millisecond, active: &active, peak: &peak}
	e, st := testEngine(t, &fakeDialer{session: fs}, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	devID, _ := st.CreateDevice(ctx, domain.Device{Name: "r1", Address: "x"})

	// Two runs, same device, different kinds: must execute one at a time.
	if _, ok, _ := st.EnqueueRun(ctx, domain.JobConfigBackup, devID, 0); !ok {
		t.Fatal("enqueue 1")
	}
	if _, ok, _ := st.EnqueueRun(ctx, domain.JobFacts, devID, 0); !ok {
		t.Fatal("enqueue 2")
	}
	// Duplicate of a queued run is not re-added.
	if _, ok, _ := st.EnqueueRun(ctx, domain.JobConfigBackup, devID, 0); ok {
		t.Fatal("duplicate enqueued")
	}

	done := make(chan error, 1)
	go func() { done <- e.Run(ctx) }()

	deadline := time.After(10 * time.Second)
	for {
		runs, _ := st.ListRuns(ctx, 10)
		finished := 0
		for _, r := range runs {
			if r.State == domain.JobSucceeded {
				finished++
			}
			if r.State == domain.JobFailed {
				t.Fatalf("run failed: %+v", r)
			}
		}
		if finished == 2 {
			break
		}
		select {
		case <-deadline:
			t.Fatalf("timeout; runs: %+v", runs)
		case <-time.After(50 * time.Millisecond):
		}
	}
	cancel()
	<-done

	if p := peak.Load(); p > 1 {
		t.Fatalf("device concurrency peak = %d, want 1", p)
	}
}

func TestRequeueStaleAtBoot(t *testing.T) {
	e, st := testEngine(t, &fakeDialer{session: &fakeSession{export: exportV1, version: "7"}}, nil)
	ctx := context.Background()
	devID, _ := st.CreateDevice(ctx, domain.Device{Name: "r1", Address: "x"})
	id, _, _ := st.EnqueueRun(ctx, domain.JobFacts, devID, 0)
	if ok, _ := st.MarkRunning(ctx, id); !ok {
		t.Fatal("mark running")
	}
	// Daemon "crashed" here. Boot recovery requeues the stranded run.
	rctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	_ = e.Run(rctx) // returns when rctx expires
	runs, _ := st.ListRuns(ctx, 5)
	if len(runs) != 1 || runs[0].State != domain.JobSucceeded {
		t.Fatalf("stale run not recovered: %+v", runs)
	}
	_ = e // silence
}

// TestShutdownRequeuesRunInsteadOfFailingIt is a regression test: a run cut
// short by daemon shutdown used to be recorded as JobFailed, while the very
// same run interrupted by a crash was requeued at next boot (RequeueStale).
// So the tidy stop was the destructive one — `systemctl restart` during a
// nightly backup wave permanently failed the interrupted runs and polluted
// the dashboard, where `kill -9` would have retried them.
func TestShutdownRequeuesRunInsteadOfFailingIt(t *testing.T) {
	// A backup that takes long enough to still be in flight when we stop.
	fs := &fakeSession{export: exportV1, version: "7.23.1", delay: 30 * time.Second}
	e, st := testEngine(t, &fakeDialer{session: fs}, nil)
	ctx := context.Background()
	devID, err := st.CreateDevice(ctx, domain.Device{Name: "r1", Address: "x"})
	if err != nil {
		t.Fatal(err)
	}
	runID, _, err := st.EnqueueRun(ctx, domain.JobConfigBackup, devID, 0)
	if err != nil {
		t.Fatal(err)
	}

	runState := func() domain.JobState {
		t.Helper()
		runs, err := st.ListRuns(ctx, 10)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range runs {
			if r.ID == runID {
				return r.State
			}
		}
		t.Fatalf("run %d vanished", runID)
		return ""
	}

	runCtx, stop := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { defer close(done); _ = e.Run(runCtx) }()

	// Wait for the dispatcher to actually pick the run up.
	deadline := time.After(5 * time.Second)
	for runState() != domain.JobRunning {
		select {
		case <-deadline:
			t.Fatalf("run never started (state %q)", runState())
		case <-time.After(20 * time.Millisecond):
		}
	}

	stop() // graceful shutdown, mid-run
	<-done

	switch st := runState(); st {
	case domain.JobFailed:
		t.Fatal("a run interrupted by shutdown was recorded as failed; a crash at the same moment would have requeued it")
	case domain.JobQueued:
	default:
		t.Fatalf("run state after shutdown = %q, want %q", st, domain.JobQueued)
	}
}

// TestDeviceLeaseRenewedWhileClaimed is a regression test: a claim used to
// take the cross-process lease exactly once, so an operation outliving the
// TTL (a firmware upgrade's double reboot, a deadman-window wait) silently
// lost the device to any other gonetik process — which would then dial a
// device mid-reboot. The claim must keep renewing the lease until released.
func TestDeviceLeaseRenewedWhileClaimed(t *testing.T) {
	oldEvery := deviceLockRenewEvery
	deviceLockRenewEvery = 20 * time.Millisecond
	defer func() { deviceLockRenewEvery = oldEvery }()

	e1, st := testEngine(t, &fakeDialer{}, nil)
	e2 := New(st, &fakeDialer{}, nil, slog.New(slog.DiscardHandler), 4)
	ctx := context.Background()
	devID, err := st.CreateDevice(ctx, domain.Device{Name: "r1", Address: "x"})
	if err != nil {
		t.Fatal(err)
	}

	_, release, err := e1.claimDeviceForOp(ctx, devID)
	if err != nil {
		t.Fatal(err)
	}

	// Simulate the operation outliving the original lease: force-expire it
	// (an owner may always rewrite its own lease, so a negative TTL lands).
	// Without renewal this is exactly the takeover window the bug left open.
	if ok, err := st.AcquireDeviceLock(ctx, devID, e1.ownerID, -time.Second); err != nil || !ok {
		t.Fatalf("force-expire: ok=%v err=%v", ok, err)
	}

	// Give the heartbeat a few ticks to re-extend the lease, then a second
	// process must still be locked out.
	time.Sleep(150 * time.Millisecond)
	if e2.claimDeviceNow(ctx, devID) {
		t.Fatal("second process claimed the device while the first still held it — lease was not renewed")
	}

	// After release, the device frees up promptly (no lingering heartbeat).
	release()
	if !e2.claimDeviceNow(ctx, devID) {
		t.Fatal("device still locked after release")
	}
	e2.releaseDeviceFull(ctx, devID)
}

// TestReleaseOutlastsAnInFlightRenewal exercises the release/renewal handoff
// under a hot heartbeat: after release() returns, the lease must be gone —
// never written back by a renewal that was in flight.
//
// Honesty about what this proves: the resurrect it guards against was NOT
// reproducible before the fix, because the store runs on one connection and
// database/sql refuses to execute on a cancelled context, so a cancelled
// renewal can never reach the database. The fix (release waits for the
// heartbeat goroutine to exit) makes that an explicit invariant of this code
// rather than a property inherited from two libraries' internals — and this
// test pins the handoff so a future change to either cannot quietly reopen it.
func TestReleaseOutlastsAnInFlightRenewal(t *testing.T) {
	oldEvery := deviceLockRenewEvery
	deviceLockRenewEvery = time.Millisecond
	defer func() { deviceLockRenewEvery = oldEvery }()

	e1, st := testEngine(t, &fakeDialer{}, nil)
	e2 := New(st, &fakeDialer{}, nil, slog.New(slog.DiscardHandler), 4)
	ctx := context.Background()
	devID, err := st.CreateDevice(ctx, domain.Device{Name: "r1", Address: "x"})
	if err != nil {
		t.Fatal(err)
	}

	// Claim, let the heartbeat run hot, then release — repeatedly, so the
	// release lands at every phase of the renewal cycle.
	for i := range 25 {
		_, release, err := e1.claimDeviceForOp(ctx, devID)
		if err != nil {
			t.Fatalf("iteration %d: claim: %v", i, err)
		}
		time.Sleep(2 * time.Millisecond) // at least one renewal in flight
		release()

		// The lease must be gone the instant release returns: a resurrected
		// one would lock this device out for the full TTL with nobody running.
		if !e2.claimDeviceNow(ctx, devID) {
			t.Fatalf("iteration %d: the device is still leased after release — an in-flight renewal wrote the lease back", i)
		}
		e2.releaseDeviceFull(ctx, devID)
	}
}
