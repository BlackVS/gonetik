package sqlite

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/BlackVS/gonetik/internal/domain"
)

func TestFirmwareIntentSurvivesReopen(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "state.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { s.Close() }()
	id, err := s.CreateDevice(ctx, domain.Device{Name: "router", Address: "x"})
	if err != nil {
		t.Fatal(err)
	}
	cid, err := s.CreateCampaign(ctx, domain.UpdateCampaign{Name: "firmware", TargetVersion: "7.24", UpgradeFirmware: true, ManualFirmwareReboot: true})
	if err != nil {
		t.Fatal(err)
	}
	if err = s.AddCampaignDevice(ctx, domain.CampaignDevice{CampaignID: cid, DeviceID: id}); err != nil {
		t.Fatal(err)
	}
	if err = s.BeginCampaignFirmware(ctx, cid, id, "7.24", "7.24"); err != nil {
		t.Fatal(err)
	}
	if err = s.BeginCampaignFirmware(ctx, cid, id, "7.24", "7.25"); err == nil {
		t.Fatal("repeated intent allowed")
	}
	if err = s.AcknowledgeCampaignFirmware(ctx, cid, id); err != nil {
		t.Fatal(err)
	}
	// A device-claim failure records no observed version. It must not erase
	// the immutable OS target needed by a later verification-only resume.
	if err = s.SetCampaignDevice(ctx, cid, id, domain.CDFailed, "", "device busy"); err != nil {
		t.Fatal(err)
	}
	if err = s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	c, err := s.GetCampaign(ctx, cid)
	if err != nil {
		t.Fatal(err)
	}
	rows, err := s.CampaignDevices(ctx, cid)
	if err != nil {
		t.Fatal(err)
	}
	page, _, err := s.CampaignDevicesPage(ctx, cid, 25, 0)
	if err != nil {
		t.Fatal(err)
	}
	if c.State != domain.CampaignAwaitingReboot || !c.ManualFirmwareReboot || rows[0].FirmwareTarget != "7.24" || rows[0].ToVersion != "7.24" || !rows[0].FirmwareStaged || page[0] != rows[0] {
		t.Fatalf("%+v %+v %+v", c, rows, page)
	}
	if _, err = s.AbortCampaign(ctx, cid); err != nil {
		t.Fatal(err)
	}
	if err = s.BeginCampaignFirmware(ctx, cid, id, "7.24", "7.25"); err == nil {
		t.Fatal("aborted campaign accepted intent")
	}
}
