package jobs

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/BlackVS/gonetik/internal/domain"
)

func TestFirmwareOnlyCampaign(t *testing.T) {
	for _, scenario := range []string{"success", "unchanged", "reboot denied", "target changed"} {
		t.Run(scenario, func(t *testing.T) {
			fs := &fakeFirmwareSession{fakeCampaignSession: fakeCampaignSession{
				fakeSession: fakeSession{version: "7.24", uptime: time.Minute}, installed: "7.24",
			}, target: "7.24"}
			fs.firmwareUnchanged = scenario == "unchanged"
			if scenario == "reboot denied" {
				fs.rebootError = errors.New("not enough permissions")
			}
			dialer := &flakyDialer{session: fs}
			fs.dialer = dialer
			e, st := campaignTestEngine(t, dialer)
			ctx := context.Background()
			id, err := st.CreateDevice(ctx, domain.Device{Name: "r1", Address: "x"})
			if err != nil {
				t.Fatal(err)
			}
			target := "7.24"
			if scenario == "target changed" {
				target = "7.25"
			}
			cid, err := e.PlanCampaign(ctx, domain.UpdateCampaign{Name: "firmware", TargetVersion: "7.24", FirmwareTarget: target, UpgradeFirmware: true}, domain.TargetSelector{Devices: []int64{id}})
			if err != nil {
				t.Fatal(err)
			}
			err = e.RunCampaign(ctx, cid)
			rows, readErr := st.CampaignDevices(ctx, cid)
			if readErr != nil {
				t.Fatal(readErr)
			}
			if fs.installs != 0 {
				t.Fatal("firmware-only update installed RouterOS")
			}
			if scenario == "success" {
				if err != nil || rows[0].State != domain.CDOK || rows[0].FirmwareVersion != target {
					t.Fatalf("result %v %+v", err, rows)
				}
			} else if scenario == "reboot denied" {
				if !errors.Is(err, ErrAwaitingReboot) || rows[0].State != domain.CDAwaitingReboot || !rows[0].FirmwareStaged {
					t.Fatalf("missing manual handoff: %v %+v", err, rows)
				}
			} else {
				if err == nil || rows[0].State != domain.CDFailed || rows[0].FirmwareVersion != "" {
					t.Fatalf("false success %v %+v", err, rows)
				}
				if scenario == "unchanged" && !strings.Contains(rows[0].Error, "verification failed") {
					t.Fatal(rows[0].Error)
				}
			}
			if scenario == "target changed" && fs.rebootCalls != 0 {
				t.Fatal("changed target rebooted")
			}
		})
	}
}

func TestFirmwareResumeAfterOSUpdate(t *testing.T) {
	fs := &fakeFirmwareSession{fakeCampaignSession: fakeCampaignSession{
		fakeSession: fakeSession{version: "7.23", uptime: time.Minute}, installed: "7.23",
	}, target: "7.24", rebootError: errors.New("not enough permissions")}
	dialer := &flakyDialer{session: fs}
	fs.dialer = dialer
	e, st := campaignTestEngine(t, dialer)
	ctx := context.Background()
	id, err := st.CreateDevice(ctx, domain.Device{Name: "r1", Address: "x"})
	if err != nil {
		t.Fatal(err)
	}
	cid, err := e.PlanCampaign(ctx, domain.UpdateCampaign{Name: "update", TargetVersion: "7.24", UpgradeFirmware: true, CheckConfigAfterUpdate: true}, domain.TargetSelector{Devices: []int64{id}})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.RunCampaign(ctx, cid); err == nil {
		t.Fatal("denied reboot passed")
	}
	if result, _ := st.ConfigCheck(ctx, id); result != nil {
		t.Fatal("check ran before firmware activation")
	}
	fs.rebootError = nil
	fs.firmwareActive = true // the administrator activates the staged firmware
	if err := e.ResumeCampaign(ctx, cid); err != nil {
		t.Fatal(err)
	}
	if result, _ := st.ConfigCheck(ctx, id); result == nil {
		t.Fatal("missing post-activation check")
	}
	rows, err := st.CampaignDevices(ctx, cid)
	if err != nil {
		t.Fatal(err)
	}
	if fs.installs != 1 || fs.rebootCalls != 1 || fs.firmwareCalls != 1 || rows[0].FirmwareVersion != "7.24" || rows[0].State != domain.CDOK {
		t.Fatalf("installs=%d reboots=%d rows=%+v", fs.installs, fs.rebootCalls, rows)
	}
}
