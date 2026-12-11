package jobs

import (
	"context"
	"errors"
	"testing"

	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/driver"
)

type transitionSession struct {
	fakeCampaignSession
	reads        int
	changeOnRead int
	drop         bool
	installErr   error
}

func (s *transitionSession) ReadUpdateState(context.Context) (driver.UpdateInfo, error) {
	s.reads++
	if s.reads == s.changeOnRead {
		s.deviceChain = "testing"
	}
	return driver.UpdateInfo{Channel: s.deviceChain, Installed: s.installed}, nil
}
func (s *transitionSession) CheckUpdate(ctx context.Context, c string) (driver.UpdateInfo, error) {
	s.deviceChain = c
	return s.fakeCampaignSession.CheckUpdate(ctx, c)
}
func (s *transitionSession) DownloadInstall(context.Context) error {
	s.installs++
	if s.installErr != nil {
		return s.installErr
	}
	s.installed = s.latest
	s.drop = true
	return nil
}
func (s *transitionSession) Facts(context.Context) (driver.Facts, error) {
	if s.drop {
		s.drop = false
		return driver.Facts{}, errors.New("reboot disconnect")
	}
	return driver.Facts{OSVersion: s.installed}, nil
}

func TestChannelTransitionExecution(t *testing.T) {
	for _, tc := range []struct {
		name, target, offer string
		changeOnRead        int
		installErr          bool
		wantInstall         int
		wantError           bool
	}{
		{"lower", "7.24.7", "7.24.7", 0, false, 1, false},
		{"higher", "7.26", "7.26", 0, false, 1, false},
		{"equal", "7.25.2", "7.25.2", 0, false, 0, false},
		{"offer changed", "7.24.7", "7.24.8", 0, false, 0, true},
		{"source stale", "7.24.7", "7.24.7", 1, false, 0, true},
		{"source changed during backup", "7.24.7", "7.24.7", 2, false, 0, true},
		{"install refused", "7.24.7", "7.24.7", 0, true, 1, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &transitionSession{fakeCampaignSession: fakeCampaignSession{installed: "7.25.2", deviceChain: "stable", latest: tc.offer}, changeOnRead: tc.changeOnRead}
			if tc.installErr {
				s.installErr = errors.New("permission denied")
			}
			e, st := campaignTestEngine(t, &namedDialer{sessions: map[string]driver.Session{"router": s}})
			ctx := context.Background()
			id, err := st.CreateDevice(ctx, domain.Device{Name: "router", Address: "x"})
			if err != nil {
				t.Fatal(err)
			}
			cid, err := e.PlanCampaign(ctx, domain.UpdateCampaign{Name: "transition", Channel: "long-term", TargetVersion: tc.target, TransitionFromChannel: "stable", TransitionFromVersion: "7.25.2"}, domain.TargetSelector{Devices: []int64{id}})
			if err != nil {
				t.Fatal(err)
			}
			c, err := st.GetCampaign(ctx, cid)
			if err != nil || c.TransitionFromChannel != "stable" || c.TransitionFromVersion != "7.25.2" {
				t.Fatalf("intent roundtrip: %+v %v", c, err)
			}
			err = e.RunCampaign(ctx, cid)
			if (err != nil) != tc.wantError || s.installs != tc.wantInstall {
				t.Fatalf("error=%v installs=%d", err, s.installs)
			}
			if tc.wantError && s.deviceChain == "long-term" {
				before := s.installs
				if err := e.ResumeCampaign(ctx, cid); err == nil {
					t.Fatal("resumed a partially changed transition without new confirmation")
				}
				if s.installs != before {
					t.Fatal("retry installed again")
				}
			}
		})
	}
}

func TestChannelTransitionValidation(t *testing.T) {
	base := domain.UpdateCampaign{Channel: "long-term", TargetVersion: "7.24.7", TransitionFromChannel: "stable", TransitionFromVersion: "7.25.2"}
	for _, mutate := range []func(*domain.UpdateCampaign){
		func(c *domain.UpdateCampaign) { c.Channel = "stable" },
		func(c *domain.UpdateCampaign) { c.TransitionFromChannel = "" },
		func(c *domain.UpdateCampaign) { c.TransitionFromVersion = "" },
		func(c *domain.UpdateCampaign) { c.TargetVersion = "6.49.21" },
		func(c *domain.UpdateCampaign) { c.UpgradeFirmware = true },
		func(c *domain.UpdateCampaign) { c.Channel = "upgrade" },
	} {
		c := base
		mutate(&c)
		if validateChannelTransition(c) == nil {
			t.Fatalf("accepted %+v", c)
		}
	}
}

func TestChannelTransitionInterruptedAfterChannelSelection(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := &transitionSession{fakeCampaignSession: fakeCampaignSession{installed: "7.25.2", deviceChain: "stable", latest: "7.24.7", onCheck: cancel}}
	e, st := campaignTestEngine(t, &namedDialer{sessions: map[string]driver.Session{"router": s}})
	id, err := st.CreateDevice(ctx, domain.Device{Name: "router", Address: "x"})
	if err != nil {
		t.Fatal(err)
	}
	cid, err := e.PlanCampaign(ctx, domain.UpdateCampaign{Name: "transition", Channel: "long-term", TargetVersion: "7.24.7", TransitionFromChannel: "stable", TransitionFromVersion: "7.25.2"}, domain.TargetSelector{Devices: []int64{id}})
	if err != nil {
		t.Fatal(err)
	}
	if err = e.RunCampaign(ctx, cid); err == nil {
		t.Fatal("interrupted transition reported success")
	}
	if s.installs != 0 || s.deviceChain != "long-term" {
		t.Fatalf("installs=%d channel=%s", s.installs, s.deviceChain)
	}
	rows, err := st.CampaignDevices(context.Background(), cid)
	if err != nil || len(rows) != 1 || rows[0].State != domain.CDFailed {
		t.Fatalf("lost failure record: %+v %v", rows, err)
	}
}
