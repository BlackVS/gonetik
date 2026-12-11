package jobs

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/driver"
)

type firmwareInspectDialer struct {
	Dialer
	before func()
}

func (d firmwareInspectDialer) Dial(ctx context.Context, dev domain.Device) (driver.Session, error) {
	d.before()
	return d.Dialer.Dial(ctx, dev)
}

func TestManualFirmwareActivation(t *testing.T) {
	for _, mode := range []string{"denied", "unknown", "confirmed manual"} {
		t.Run(mode, func(t *testing.T) {
			fs := &fakeFirmwareSession{fakeCampaignSession: fakeCampaignSession{fakeSession: fakeSession{version: "7.23", uptime: time.Minute}, installed: "7.23"}, target: "7.24", denyReboot: true}
			if mode == "unknown" {
				fs.permissionError = errors.New("cannot read group")
			}
			if mode == "confirmed manual" {
				fs.denyReboot = false
			}
			d := &flakyDialer{session: fs}
			fs.dialer = d
			e, st := campaignTestEngine(t, d)
			ctx := context.Background()
			id, err := st.CreateDevice(ctx, domain.Device{Name: "router", Address: "x"})
			if err != nil {
				t.Fatal(err)
			}
			cid, err := e.PlanCampaign(ctx, domain.UpdateCampaign{Name: "manual", TargetVersion: "7.24", UpgradeFirmware: true, ManualFirmwareReboot: mode == "confirmed manual"}, domain.TargetSelector{Devices: []int64{id}})
			if err != nil {
				t.Fatal(err)
			}
			if err = e.RunCampaign(ctx, cid); !errors.Is(err, ErrAwaitingReboot) {
				t.Fatal(err)
			}
			camp, _ := st.GetCampaign(ctx, cid)
			rows, _ := st.CampaignDevices(ctx, cid)
			if camp.State != domain.CampaignAwaitingReboot || rows[0].State != domain.CDAwaitingReboot || rows[0].FirmwareTarget != "7.24" || !rows[0].FirmwareStaged {
				t.Fatalf("%+v %+v", camp, rows)
			}
			// A new engine represents a service restart. Early resume does no writes.
			restarted := New(st, d, nil, e.Logger, 1)
			if err = restarted.ResumeCampaign(ctx, cid); !errors.Is(err, ErrAwaitingReboot) {
				t.Fatal(err)
			}
			fs.firmwareActive = true // administrator reboot, outside Gonetik
			if err = restarted.ResumeCampaign(ctx, cid); err != nil {
				t.Fatal(err)
			}
			rows, _ = st.CampaignDevices(ctx, cid)
			camp, _ = st.GetCampaign(ctx, cid)
			if fs.installs != 1 || fs.firmwareCalls != 1 || fs.rebootCalls != 0 || rows[0].FirmwareVersion != "7.24" || rows[0].State != domain.CDOK || camp.State != domain.CampaignDone {
				t.Fatalf("install=%d stage=%d reboot=%d %+v %+v", fs.installs, fs.firmwareCalls, fs.rebootCalls, rows, camp)
			}
		})
	}
}

func TestInterruptedFirmwareIntentNeverRestages(t *testing.T) {
	fs := &fakeFirmwareSession{fakeCampaignSession: fakeCampaignSession{fakeSession: fakeSession{version: "7.24"}, installed: "7.24"}, target: "7.24"}
	d := &flakyDialer{session: fs}
	fs.dialer = d
	e, st := campaignTestEngine(t, d)
	ctx := context.Background()
	id, _ := st.CreateDevice(ctx, domain.Device{Name: "router", Address: "x"})
	cid, err := e.PlanCampaign(ctx, domain.UpdateCampaign{Name: "interrupted", TargetVersion: "7.24", FirmwareTarget: "7.24", UpgradeFirmware: true}, domain.TargetSelector{Devices: []int64{id}})
	if err != nil {
		t.Fatal(err)
	}
	// Crash after intent, before any positive staging acknowledgement.
	if err = st.BeginCampaignFirmware(ctx, cid, id, "7.24", "7.24"); err != nil {
		t.Fatal(err)
	}
	oldWait := campaignClaimWaitTimeout
	campaignClaimWaitTimeout = 0
	t.Cleanup(func() { campaignClaimWaitTimeout = oldWait })
	_, release, err := e.claimDeviceForOp(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	err = e.ResumeCampaign(ctx, cid)
	release()
	if err == nil {
		t.Fatal("busy device was accepted")
	}
	rows, err := st.CampaignDevices(ctx, cid)
	if err != nil || rows[0].ToVersion != "7.24" {
		t.Fatalf("claim failure lost expected OS: %+v %v", rows, err)
	}
	e.Dialer = firmwareInspectDialer{Dialer: d, before: func() {
		camp, readErr := st.GetCampaign(ctx, cid)
		if readErr != nil || camp.State != domain.CampaignAwaitingReboot {
			t.Fatalf("hard restart during verification would strand campaign: %+v %v", camp, readErr)
		}
	}}
	if err = e.ResumeCampaign(ctx, cid); !errors.Is(err, ErrAwaitingReboot) {
		t.Fatal(err)
	}
	if fs.firmwareCalls != 0 || fs.rebootCalls != 0 || fs.installs != 0 {
		t.Fatal("uncertain intent repeated a mutation")
	}
	fs.version = "7.25"
	if err = e.ResumeCampaign(ctx, cid); err == nil || errors.Is(err, ErrAwaitingReboot) {
		t.Fatalf("OS mismatch accepted: %v", err)
	}
	fs.version = "7.24"
	fs.firmwareActive = true
	if err = e.ResumeCampaign(ctx, cid); err != nil {
		t.Fatal(err)
	}
	if fs.firmwareCalls != 0 || fs.rebootCalls != 0 {
		t.Fatal("resume repeated a mutation")
	}
}
