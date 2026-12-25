package jobs

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/BlackVS/gonetik/internal/domain"
)

func TestCampaignRejectsConcurrentRunner(t *testing.T) {
	for _, separateEngine := range []bool{false, true} {
		t.Run(map[bool]string{false: "same engine", true: "other engine"}[separateEngine], func(t *testing.T) {
			entered, unblock := make(chan struct{}), make(chan struct{})
			sess := &fakeCampaignSession{fakeSession: fakeSession{version: "7.24"}, installed: "7.24"}
			sess.onCheck = func() { close(entered); <-unblock }
			e, st := campaignTestEngine(t, &fakeDialer{session: sess})
			ctx := context.Background()
			devID, err := st.CreateDevice(ctx, domain.Device{Name: "r1", Address: "x"})
			if err != nil {
				t.Fatal(err)
			}
			id, err := e.PlanCampaign(ctx, domain.UpdateCampaign{Name: "one runner", TargetVersion: "7.24", BatchSize: 1}, domain.TargetSelector{Devices: []int64{devID}})
			if err != nil {
				t.Fatal(err)
			}
			finished := make(chan error, 1)
			go func() { finished <- e.RunCampaign(ctx, id) }()
			t.Cleanup(func() {
				close(unblock)
				if err := <-finished; err != nil {
					t.Errorf("first run: %v", err)
				}
			})
			select {
			case <-entered:
			case <-time.After(30 * time.Second):
				t.Fatal("first run did not reach device")
			}
			other := e
			if separateEngine {
				other = New(st, e.Dialer, nil, e.Logger, 1)
				other.Blob = e.Blob
				other.Box = e.Box
			}
			attempt, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
			defer cancel()
			if err := other.RunCampaign(attempt, id); err == nil || !strings.Contains(err.Error(), "already running") {
				t.Errorf("concurrent runner was not rejected: %v", err)
			}
			camp, err := st.GetCampaign(ctx, id)
			if err != nil {
				t.Fatal(err)
			}
			if camp.State != domain.CampaignCanary {
				t.Errorf("contender changed active campaign state to %s", camp.State)
			}
		})
	}
}

func TestCampaignClaimCoversResumeAndAllowsAbort(t *testing.T) {
	e, st := campaignTestEngine(t, &fakeDialer{})
	ctx := context.Background()
	id, err := st.CreateCampaign(ctx, domain.UpdateCampaign{Name: "paused", State: domain.CampaignPaused})
	if err != nil {
		t.Fatal(err)
	}
	devID, err := st.CreateDevice(ctx, domain.Device{Name: "r1", Address: "x"})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.AddCampaignDevice(ctx, domain.CampaignDevice{CampaignID: id, DeviceID: devID, State: domain.CDFailed}); err != nil {
		t.Fatal(err)
	}
	_, release, err := e.claimCampaign(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	other := New(st, nil, nil, e.Logger, 1)
	if err := other.ResumeCampaign(ctx, id); err == nil || !strings.Contains(err.Error(), "already running") {
		t.Fatalf("resume bypassed claim: %v", err)
	}
	rows, err := st.CampaignDevices(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].State != domain.CDFailed {
		t.Fatalf("contending resume reset failed rows: %+v", rows)
	}
	if err := other.AbortCampaign(ctx, id); err != nil {
		t.Fatalf("claim blocked abort: %v", err)
	}
}

func TestCampaignClaimRenewsAndReleasesAfterCancellation(t *testing.T) {
	// Advance the real renewal loop and SQLite expiry checks on the same clock.
	// A slow CI worker must not consume the lease while the test is descheduled.
	synctest.Test(t, func(t *testing.T) {
		e, st := campaignTestEngine(t, &fakeDialer{})
		id, err := st.CreateCampaign(context.Background(), domain.UpdateCampaign{Name: "long run"})
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		check, release, err := e.claimCampaign(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		defer cancel()
		defer release()
		time.Sleep(2 * campaignLockTTL)
		if err := check(); err != nil {
			t.Fatal(err)
		}
		if _, duplicateRelease, err := e.claimCampaign(context.Background(), id); err == nil {
			duplicateRelease()
			t.Fatal("live claim expired despite renewal")
		} else if !strings.Contains(err.Error(), "already running") {
			t.Fatal(err)
		}
		cancel()
		release()
		_, nextRelease, err := e.claimCampaign(context.Background(), id)
		if err != nil {
			t.Fatalf("claim leaked after cancellation: %v", err)
		}
		nextRelease()
	})
}

func TestLostCampaignClaimCannotReleaseSuccessor(t *testing.T) {
	oldTTL, oldEvery := campaignLockTTL, campaignLockRenewEvery
	campaignLockTTL, campaignLockRenewEvery = 20*time.Millisecond, time.Hour
	t.Cleanup(func() { campaignLockTTL, campaignLockRenewEvery = oldTTL, oldEvery })
	e, st := campaignTestEngine(t, &fakeDialer{})
	ctx := context.Background()
	id, err := st.CreateCampaign(ctx, domain.UpdateCampaign{Name: "takeover"})
	if err != nil {
		t.Fatal(err)
	}
	oldCheck, oldRelease, err := e.claimCampaign(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	defer oldRelease()
	time.Sleep(40 * time.Millisecond)
	campaignLockTTL = time.Minute
	newCheck, newRelease, err := e.claimCampaign(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	defer newRelease()
	if err := oldCheck(); err == nil {
		t.Fatal("stale runner still owns campaign")
	}
	oldRelease()
	if err := newCheck(); err != nil {
		t.Fatalf("stale release removed new claim: %v", err)
	}
}

func TestCampaignLossDuringDeviceDoesNotOverwriteSuccessor(t *testing.T) {
	oldTTL, oldEvery := campaignLockTTL, campaignLockRenewEvery
	campaignLockTTL, campaignLockRenewEvery = 200*time.Millisecond, time.Hour
	t.Cleanup(func() { campaignLockTTL, campaignLockRenewEvery = oldTTL, oldEvery })
	sess := &fakeCampaignSession{fakeSession: fakeSession{version: "7.24"}, installed: "7.24"}
	e, st := campaignTestEngine(t, &fakeDialer{session: sess})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	devID, err := st.CreateDevice(ctx, domain.Device{Name: "r1", Address: "x"})
	if err != nil {
		t.Fatal(err)
	}
	id, err := e.PlanCampaign(ctx, domain.UpdateCampaign{Name: "soak", TargetVersion: "7.24", SoakMinutes: 1, BatchSize: 1}, domain.TargetSelector{Devices: []int64{devID}})
	if err != nil {
		t.Fatal(err)
	}
	takeover := make(chan error, 1)
	sess.onCheck = func() {
		time.Sleep(250 * time.Millisecond)
		if ok, err := st.AcquireCampaignLock(ctx, id, "successor", time.Minute); err != nil || !ok {
			takeover <- fmt.Errorf("successor claim: %v %v", ok, err)
			return
		}
		if ok, err := st.SetCampaignState(ctx, id, domain.CampaignDone); err != nil || !ok {
			takeover <- fmt.Errorf("successor result: %v %v", ok, err)
			return
		}
		takeover <- nil
	}
	finished := make(chan error, 1)
	go func() { finished <- e.RunCampaign(ctx, id) }()
	select {
	case setupErr := <-takeover:
		if setupErr != nil {
			cancel()
			<-finished
			t.Fatal(setupErr)
		}
	case <-time.After(30 * time.Second):
		cancel()
		t.Fatalf("takeover setup timed out; runner returned: %v", <-finished)
	}
	select {
	case err = <-finished:
	case <-time.After(5 * time.Second):
		cancel()
		err = <-finished
		t.Error("old runner entered soak instead of stopping after ownership loss")
	}
	if err == nil || !strings.Contains(err.Error(), "claim lost") {
		t.Fatalf("lost runner: %v", err)
	}
	camp, err := st.GetCampaign(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	if camp.State != domain.CampaignDone {
		t.Fatalf("old runner overwrote successor with %s", camp.State)
	}
}

func TestCampaignOwnershipCheckedAfterDeviceWait(t *testing.T) {
	oldWait := campaignClaimWaitTimeout
	campaignClaimWaitTimeout = 0
	t.Cleanup(func() { campaignClaimWaitTimeout = oldWait })
	for _, busy := range []bool{false, true} {
		t.Run(map[bool]string{false: "acquired", true: "busy"}[busy], func(t *testing.T) {
			e, st := campaignTestEngine(t, &fakeDialer{fails: true})
			ctx := context.Background()
			devID, err := st.CreateDevice(ctx, domain.Device{Name: "r1", Address: "x"})
			if err != nil {
				t.Fatal(err)
			}
			id, err := e.PlanCampaign(ctx, domain.UpdateCampaign{Name: "wait", TargetVersion: "7.24", BatchSize: 1}, domain.TargetSelector{Devices: []int64{devID}})
			if err != nil {
				t.Fatal(err)
			}
			if busy {
				_, release, err := e.claimDeviceForOp(ctx, devID)
				if err != nil {
					t.Fatal(err)
				}
				defer release()
			}
			lost := errors.New("claim lost while waiting")
			ctx = context.WithValue(ctx, campaignClaimKey{}, func() error { return lost })
			if err := e.upgradeCampaignDeviceClaimed(ctx, domain.UpdateCampaign{ID: id}, domain.CampaignDevice{DeviceID: devID}, nil); !errors.Is(err, lost) {
				t.Fatalf("lost ownership ignored: %v", err)
			}
			rows, err := st.CampaignDevices(ctx, id)
			if err != nil {
				t.Fatal(err)
			}
			if len(rows) != 1 || rows[0].State != domain.CDPending {
				t.Fatalf("lost runner changed device progress: %+v", rows)
			}
		})
	}
}
