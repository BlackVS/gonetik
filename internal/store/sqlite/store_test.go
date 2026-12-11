package sqlite

import (
	"context"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/BlackVS/gonetik/internal/domain"
)

func openTest(t *testing.T) *Store {
	t.Helper()
	s, err := Open(filepath.Join(t.TempDir(), "gonetik.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func TestMigrateIdempotent(t *testing.T) {
	s := openTest(t)
	// A second migrate pass over an up-to-date schema is a no-op.
	if err := s.migrate(); err != nil {
		t.Fatal(err)
	}
}

// TestEnqueueRunDedupIsAtomic is a regression test: the queued-run dedup was a
// SELECT followed by an INSERT. SetMaxOpenConns(1) serializes statements, not
// pairs of them, so a cron fire (its own goroutine) racing a REST or CLI
// enqueue for the same device+kind could both miss the SELECT and both insert,
// queueing the same work twice.
func TestEnqueueRunDedupIsAtomic(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	devID, err := s.CreateDevice(ctx, domain.Device{Name: "r1", Address: "10.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}

	const racers = 8
	var wg sync.WaitGroup
	ids := make([]int64, racers)
	enq := make([]bool, racers)
	errs := make([]error, racers)
	start := make(chan struct{})
	for i := range racers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start // release them together
			ids[i], enq[i], errs[i] = s.EnqueueRun(ctx, domain.JobConfigBackup, devID, 0)
		}()
	}
	close(start)
	wg.Wait()

	created := 0
	for i := range racers {
		if errs[i] != nil {
			t.Fatalf("racer %d: %v", i, errs[i])
		}
		if enq[i] {
			created++
		}
		if ids[i] == 0 {
			t.Fatalf("racer %d got no run id", i)
		}
	}
	if created != 1 {
		t.Fatalf("%d racers reported enqueuing a new run; exactly one should have", created)
	}
	runs, err := s.QueuedRuns(ctx, 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(runs) != 1 {
		t.Fatalf("queue holds %d runs for one device+kind, want 1", len(runs))
	}
	// Every racer must have been handed the id of the single real run.
	for i := range racers {
		if ids[i] != runs[0].ID {
			t.Fatalf("racer %d got run id %d, want the queued run %d", i, ids[i], runs[0].ID)
		}
	}
}

// TestRecoverInterruptedChangePlans is a regression test: applying and
// rolling_back are in-progress states that nothing else may transition out of
// (that is what makes the claim mechanism safe). A crash mid-run therefore
// strands the plan forever — neither appliable nor rollbackable — unless boot
// lands it somewhere an operator can act on.
func TestRecoverInterruptedChangePlans(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	devID, err := s.CreateDevice(ctx, domain.Device{Name: "r1", Address: "10.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	mk := func(state domain.ChangePlanState) int64 {
		t.Helper()
		id, err := s.CreateChangePlan(ctx, domain.ChangePlan{Title: "p", Script: "/x"}, []int64{devID})
		if err != nil {
			t.Fatal(err)
		}
		if err := s.SetChangePlanState(ctx, id, state); err != nil {
			t.Fatal(err)
		}
		return id
	}
	applying := mk(domain.ChangeApplying)
	rollingBack := mk(domain.ChangeRollingBack)
	done := mk(domain.ChangeDone)

	n, err := s.RecoverInterruptedChangePlans(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Fatalf("recovered %d plans, want 2 (applying + rolling_back)", n)
	}
	for _, tc := range []struct {
		name string
		id   int64
		want domain.ChangePlanState
	}{
		{"interrupted apply", applying, domain.ChangeFailed},
		{"interrupted rollback", rollingBack, domain.ChangeFailed},
		{"a finished plan is untouched", done, domain.ChangeDone},
	} {
		p, err := s.GetChangePlan(ctx, tc.id)
		if err != nil {
			t.Fatal(err)
		}
		if p.State != tc.want {
			t.Fatalf("%s: state = %q, want %q", tc.name, p.State, tc.want)
		}
	}
}

// TestRequeueRefundsTheAttempt is a regression test: MarkRunning counts an
// attempt against the transient-retry budget, but a run cut short by a daemon
// restart (graceful or crash) never got its chance. Charging it meant a run
// unlucky enough to be interrupted twice was then failed outright by its first
// genuine transient error instead of retried — restarts silently ate the
// budget.
func TestRequeueRefundsTheAttempt(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	devID, err := s.CreateDevice(ctx, domain.Device{Name: "r1", Address: "10.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	attemptOf := func(id int64) int {
		t.Helper()
		runs, err := s.ListRuns(ctx, 50)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range runs {
			if r.ID == id {
				return r.Attempt
			}
		}
		t.Fatalf("run %d not found", id)
		return 0
	}

	// Graceful shutdown: run it, interrupt it, and the attempt comes back.
	graceful, _, err := s.EnqueueRun(ctx, domain.JobConfigBackup, devID, 0)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := s.MarkRunning(ctx, graceful); err != nil || !ok {
		t.Fatalf("mark running: ok=%v err=%v", ok, err)
	}
	if got := attemptOf(graceful); got != 1 {
		t.Fatalf("attempt after MarkRunning = %d, want 1", got)
	}
	if err := s.RequeueInterrupted(ctx, graceful, "interrupted by shutdown"); err != nil {
		t.Fatal(err)
	}
	if got := attemptOf(graceful); got != 0 {
		t.Fatalf("attempt after a shutdown requeue = %d, want 0 — the restart consumed a retry the run never spent", got)
	}

	// Crash recovery (RequeueStale at boot) must behave the same way.
	if ok, err := s.MarkRunning(ctx, graceful); err != nil || !ok {
		t.Fatalf("mark running again: ok=%v err=%v", ok, err)
	}
	if _, err := s.RequeueStale(ctx); err != nil {
		t.Fatal(err)
	}
	if got := attemptOf(graceful); got != 0 {
		t.Fatalf("attempt after a crash requeue = %d, want 0", got)
	}

	// A real retry (a transient failure) still spends one: the refund must not
	// make the budget unbounded.
	if ok, err := s.MarkRunning(ctx, graceful); err != nil || !ok {
		t.Fatalf("mark running for the retry case: ok=%v err=%v", ok, err)
	}
	if err := s.RequeueForRetry(ctx, graceful, time.Now().Add(time.Minute), "device unreachable"); err != nil {
		t.Fatal(err)
	}
	if got := attemptOf(graceful); got != 1 {
		t.Fatalf("attempt after a transient-failure retry = %d, want 1 — the retry budget must still be spent", got)
	}
}

// TestEnqueueRunDedupsPerDefinition is a regression test: the dedup keyed on
// (kind, device) alone, so two schedules of one kind on one device — an hourly
// plain backup and a nightly show-sensitive one, say — suppressed each other.
// The second was silently dropped, and the surviving run executed with the
// *other* definition's parameters, because params are read from the queued
// row's definition_id. Distinct definitions must queue distinctly; a repeat of
// the same definition (and a repeated manual enqueue) must still collapse.
func TestEnqueueRunDedupsPerDefinition(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	devID, err := s.CreateDevice(ctx, domain.Device{Name: "r1", Address: "10.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	hourly, err := s.CreateJobDef(ctx, domain.JobDefinition{
		Name: "hourly", Kind: domain.JobConfigBackup, CronExpr: "0 * * * *", Enabled: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	nightly, err := s.CreateJobDef(ctx, domain.JobDefinition{
		Name: "nightly-sensitive", Kind: domain.JobConfigBackup, CronExpr: "0 2 * * *", Enabled: true,
		Params: map[string]string{"sensitive": "true"},
	})
	if err != nil {
		t.Fatal(err)
	}

	h1, enq, err := s.EnqueueRun(ctx, domain.JobConfigBackup, devID, hourly)
	if err != nil || !enq {
		t.Fatalf("hourly enqueue: id=%d enqueued=%v err=%v", h1, enq, err)
	}
	// The nightly schedule is different work with different parameters: it
	// must not be swallowed by the hourly run already sitting in the queue.
	n1, enq, err := s.EnqueueRun(ctx, domain.JobConfigBackup, devID, nightly)
	if err != nil {
		t.Fatal(err)
	}
	if !enq || n1 == h1 {
		t.Fatalf("the nightly sensitive backup was deduped against the hourly one (id=%d, enqueued=%v) — it would never run, "+
			"and the surviving run would carry the wrong params", n1, enq)
	}
	// The same definition twice still collapses — the double-click case the
	// dedup exists for.
	if _, enq, err := s.EnqueueRun(ctx, domain.JobConfigBackup, devID, hourly); err != nil || enq {
		t.Fatalf("the same definition queued twice: enqueued=%v err=%v", enq, err)
	}

	// A MANUAL enqueue ("Back up now", definition 0) means "make sure this
	// happens", and a run already queued for this device+kind satisfies it —
	// whoever queued it. It must fold into the existing run rather than back
	// the device up a second time in a row.
	m1, enq, err := s.EnqueueRun(ctx, domain.JobConfigBackup, devID, 0)
	if err != nil {
		t.Fatal(err)
	}
	if enq {
		t.Fatal("a manual enqueue queued a second backup while one was already queued for this device")
	}
	if m1 != h1 && m1 != n1 {
		t.Fatalf("manual enqueue returned run %d, want one of the queued runs (%d, %d)", m1, h1, n1)
	}

	runs, err := s.QueuedRuns(ctx, 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(runs) != 2 {
		t.Fatalf("queue holds %d runs, want 2 (hourly, nightly)", len(runs))
	}

	// With nothing queued, the manual enqueue does create a run.
	if err := s.FinishRun(ctx, h1, domain.JobSucceeded, "", ""); err != nil {
		t.Fatal(err)
	}
	if err := s.FinishRun(ctx, n1, domain.JobSucceeded, "", ""); err != nil {
		t.Fatal(err)
	}
	if id, enq, err := s.EnqueueRun(ctx, domain.JobConfigBackup, devID, 0); err != nil || !enq || id == 0 {
		t.Fatalf("manual enqueue on an empty queue: id=%d enqueued=%v err=%v", id, enq, err)
	}
}

func TestSetCredentialCipher(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()

	credID, err := s.CreateCredential(ctx, "lab", "admin", []byte{0})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetCredentialCipher(ctx, credID, []byte{9, 9, 9}); err != nil {
		t.Fatal(err)
	}
	name, username, sealed, err := s.CredentialCipher(ctx, credID)
	if err != nil {
		t.Fatal(err)
	}
	if name != "lab" || username != "admin" {
		t.Fatalf("got name=%q username=%q", name, username)
	}
	if len(sealed) != 3 || sealed[0] != 9 {
		t.Fatalf("SetCredentialCipher did not update the ciphertext: got %v", sealed)
	}
}

func TestDeviceLockAcquireReleaseSemantics(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	devID, err := s.CreateDevice(ctx, domain.Device{Name: "r1", Address: "10.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}

	ok, err := s.AcquireDeviceLock(ctx, devID, "owner-a", time.Minute)
	if err != nil || !ok {
		t.Fatalf("first acquire: ok=%v err=%v", ok, err)
	}
	// A different owner is blocked while the lease is live.
	if ok, err := s.AcquireDeviceLock(ctx, devID, "owner-b", time.Minute); err != nil || ok {
		t.Fatalf("second owner should be blocked: ok=%v err=%v", ok, err)
	}
	// The same owner can renew (reentrant) without contention.
	if ok, err := s.AcquireDeviceLock(ctx, devID, "owner-a", time.Minute); err != nil || !ok {
		t.Fatalf("same-owner renew: ok=%v err=%v", ok, err)
	}
	// Releasing as the wrong owner is a no-op; the real owner's lease survives.
	if err := s.ReleaseDeviceLock(ctx, devID, "owner-b"); err != nil {
		t.Fatal(err)
	}
	if ok, err := s.AcquireDeviceLock(ctx, devID, "owner-b", time.Minute); err != nil || ok {
		t.Fatalf("lease should still be held by owner-a after owner-b's no-op release: ok=%v err=%v", ok, err)
	}
	// The real owner releases; now anyone can acquire.
	if err := s.ReleaseDeviceLock(ctx, devID, "owner-a"); err != nil {
		t.Fatal(err)
	}
	if ok, err := s.AcquireDeviceLock(ctx, devID, "owner-b", time.Minute); err != nil || !ok {
		t.Fatalf("acquire after release: ok=%v err=%v", ok, err)
	}
}

// TestDeviceLockExpiredLeaseCanBeTakenOver is a regression test for the
// self-healing property a lease needs: if a process crashes while holding
// one, a different owner must be able to take over once it expires, rather
// than the device being locked forever.
func TestDeviceLockExpiredLeaseCanBeTakenOver(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	devID, err := s.CreateDevice(ctx, domain.Device{Name: "r1", Address: "10.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := s.AcquireDeviceLock(ctx, devID, "owner-a", -time.Second); err != nil || !ok {
		// A negative TTL immediately produces an already-expired lease.
		t.Fatalf("initial acquire: ok=%v err=%v", ok, err)
	}
	if ok, err := s.AcquireDeviceLock(ctx, devID, "owner-b", time.Minute); err != nil || !ok {
		t.Fatalf("take over an expired lease: ok=%v err=%v", ok, err)
	}
}

func TestDeviceRoundTrip(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()

	credID, err := s.CreateCredential(ctx, "lab", "admin", []byte{1, 2, 3})
	if err != nil {
		t.Fatal(err)
	}
	id, err := s.CreateDevice(ctx, domain.Device{
		Name: "r1", Address: "10.0.0.1", CredentialID: credID, Tags: []string{"lab"},
	})
	if err != nil {
		t.Fatal(err)
	}

	d, err := s.GetDevice(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if d.Name != "r1" || d.Port != 22 || d.Driver != "routeros" || d.Status != domain.StatusUnknown {
		t.Fatalf("device defaults: %+v", d)
	}
	if len(d.Tags) != 1 || d.Tags[0] != "lab" {
		t.Fatalf("tags: %v", d.Tags)
	}

	if err := s.UpdateDeviceFacts(ctx, id, domain.Device{OSVersion: "7.20", Board: "CHR", Arch: "x86_64"}); err != nil {
		t.Fatal(err)
	}
	d, _ = s.GetDevice(ctx, id)
	if d.Status != domain.StatusUp || d.OSVersion != "7.20" || d.LastSeen.IsZero() {
		t.Fatalf("after facts: %+v", d)
	}

	list, err := s.ListDevices(ctx)
	if err != nil || len(list) != 1 {
		t.Fatalf("list: %v, %v", list, err)
	}
}

func TestHostKeyPinning(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	id, _ := s.CreateDevice(ctx, domain.Device{Name: "r1", Address: "10.0.0.1"})

	key, err := s.KnownHostKey(ctx, id)
	if err != nil || key != "" {
		t.Fatalf("expected no key yet, got %q, %v", key, err)
	}
	if err := s.PinHostKey(ctx, id, "ssh-ed25519", "ssh-ed25519 AAAA...", "SHA256:xyz"); err != nil {
		t.Fatal(err)
	}
	key, err = s.KnownHostKey(ctx, id)
	if err != nil || key != "ssh-ed25519 AAAA..." {
		t.Fatalf("pinned key: %q, %v", key, err)
	}
}

func TestTokens(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	if err := s.CreateToken(ctx, "admin", "abcd", []string{"read", "admin"}, nil); err != nil {
		t.Fatal(err)
	}
	name, scopes, err := s.TokenByHash(ctx, "abcd")
	if err != nil || name != "admin" || len(scopes) != 2 {
		t.Fatalf("token lookup: %s %v %v", name, scopes, err)
	}
	if _, _, err := s.TokenByHash(ctx, "nope"); err == nil {
		t.Fatal("unknown token accepted")
	}

	// Expiry round-trip: a future expiry is accepted, a past one rejected.
	future := time.Now().Add(time.Hour)
	if err := s.CreateToken(ctx, "fresh", "f1", []string{"read"}, &future); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.TokenByHash(ctx, "f1"); err != nil {
		t.Fatalf("unexpired token rejected: %v", err)
	}
	past := time.Now().Add(-time.Hour)
	if err := s.CreateToken(ctx, "stale", "s1", []string{"read"}, &past); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.TokenByHash(ctx, "s1"); err == nil {
		t.Fatal("expired token accepted")
	}

	// List exposes metadata, never hashes; revoke removes the token.
	tokens, err := s.ListTokens(ctx)
	if err != nil || len(tokens) != 3 {
		t.Fatalf("list: %+v err=%v", tokens, err)
	}
	if err := s.DeleteToken(ctx, "stale"); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteToken(ctx, "stale"); err == nil {
		t.Fatal("expected second revoke to error")
	}
	if _, _, err := s.TokenByHash(ctx, "abcd"); err != nil {
		t.Fatalf("surviving token broken after revoke: %v", err)
	}
}
