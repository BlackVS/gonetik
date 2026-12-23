package sqlite

import (
	"context"
	"fmt"
	"github.com/BlackVS/gonetik/internal/domain"
	"testing"
)

func TestUpdateEligibilityCountsAndPages(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	cases := []struct {
		installed, offered string
		flag, want         bool
	}{
		{"7.24.2", "7.25.2", true, true},
		{"7.25.2", "7.25.2", true, false},
		{"7.26", "7.25.2", true, false},
		{"7.9", "7.10", true, true},
		{"7.25beta9", "7.25beta10", true, true},
		{"7.25rc2", "7.25", true, true},
		{"7.25", "7.25rc2", true, false},
		{"7.25.2 (stable)", "7.25.2", true, false},
		{"7.25", "7.25.0", true, false},
		{"", "7.25.2", true, false},
		{"unknown", "7.25.2", true, false},
		{"7.25", "unknown", true, false},
		{"7.24", "7.25", false, false},
	}
	var want []int64
	for i, tc := range cases {
		id, err := s.CreateDevice(ctx, domain.Device{Name: fmt.Sprintf("router-%02d", i), Address: "127.0.0.1"})
		if err != nil {
			t.Fatal(err)
		}
		if err = s.RecordDeviceUpdateCheck(ctx, id, tc.installed, tc.offered, "stable", "", "", tc.flag); err != nil {
			t.Fatal(err)
		}
		if tc.want {
			want = append(want, id)
		}
	}
	stats, err := s.DashboardStats(ctx)
	if err != nil || stats.UpdatesAvailable != len(want) {
		t.Fatalf("stats=%+v err=%v want=%d", stats, err, len(want))
	}
	for offset := 0; offset <= len(want); offset++ {
		page, total, err := s.ListDevicesPageFiltered(ctx, "name", false, 1, offset, "updates")
		if err != nil || total != len(want) {
			t.Fatalf("total=%d err=%v", total, err)
		}
		if offset == len(want) {
			if len(page) != 0 {
				t.Fatal("past-end page not empty")
			}
			continue
		}
		if len(page) != 1 || page[0].ID != want[offset] {
			t.Fatalf("offset=%d page=%+v", offset, page)
		}
	}
	// Ordinary inventory refresh after an out-of-band upgrade invalidates
	// the old offer for both consumers.
	id := want[0]
	if err = s.UpdateDeviceFacts(ctx, id, domain.Device{OSVersion: "7.25.2"}); err != nil {
		t.Fatal(err)
	}
	stats, err = s.DashboardStats(ctx)
	if err != nil || stats.UpdatesAvailable != len(want)-1 {
		t.Fatalf("after facts stats=%+v err=%v", stats, err)
	}
	page, total, err := s.ListDevicesPageFiltered(ctx, "name", true, 100, 0, "updates")
	if err != nil || total != len(want)-1 {
		t.Fatalf("after facts total=%d err=%v", total, err)
	}
	for _, d := range page {
		if d.ID == id {
			t.Fatal("upgraded router still in filter")
		}
	}
	// A later scheduled check can publish a genuinely newer offer again.
	if err = s.RecordDeviceUpdateCheck(ctx, id, "7.25.2", "7.26", "stable", "", "", true); err != nil {
		t.Fatal(err)
	}
	stats, err = s.DashboardStats(ctx)
	if err != nil || stats.UpdatesAvailable != len(want) {
		t.Fatalf("new offer stats=%+v err=%v", stats, err)
	}
}

func TestManualUpgradeFacts(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	id, err := s.CreateDevice(ctx, domain.Device{Name: "router", Address: "x"})
	if err != nil {
		t.Fatal(err)
	}
	if err = s.RecordDeviceUpdateCheck(ctx, id, "7.25.2", "7.25.4", "stable", "7.25", "7.25.2", true); err != nil {
		t.Fatal(err)
	}
	refresh := func(os, fw, target string) domain.Device {
		t.Helper()
		if err := s.UpdateDeviceFacts(ctx, id, domain.Device{OSVersion: os, FirmwareCurrent: fw, FirmwareAvailable: target}); err != nil {
			t.Fatal(err)
		}
		d, err := s.GetDevice(ctx, id)
		if err != nil || d.FirmwareCurrent != fw || d.FirmwareAvailable != target {
			t.Fatalf("firmware %q/%q, err=%v", d.FirmwareCurrent, d.FirmwareAvailable, err)
		}
		return d
	}
	d := refresh("7.25.2", "7.25.2", "7.25.2")
	if d.UpdateCheckedAt.IsZero() || !d.UpdateAvailable || d.LatestVersion != "7.25.4" || d.UpdateChannel != "stable" {
		t.Fatal("lost same-version package evidence")
	}
	d = refresh("7.25.3", "7.25.2", "7.25.3")
	if !d.UpdateCheckedAt.IsZero() || d.UpdateAvailable || d.LatestVersion != "" || d.UpdateChannel != "" {
		t.Fatal("stale package evidence survived manual upgrade")
	}
	refresh("7.25.3", "", "")
}

func TestFirmwareHistoryTransitions(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	for _, prior := range []string{"unknown", "live", "historical"} {
		for _, next := range []struct {
			name, current, bundle string
			unsupported           bool
		}{
			{"complete", "7.25", "7.26", false}, {"current only", "7.25", "", false}, {"missing", "", "", false}, {"unsupported", "", "", true},
		} {
			for _, path := range []string{"facts", "check"} {
				t.Run(prior+"/"+next.name+"/"+path, func(t *testing.T) {
					id, err := s.CreateDevice(ctx, domain.Device{Name: t.Name(), Address: "x"})
					if err != nil {
						t.Fatal(err)
					}
					if prior != "unknown" {
						if err = s.RecordDeviceUpdateCheck(ctx, id, "7.25", "7.26", "stable", "7.24", "7.25", true); err != nil {
							t.Fatal(err)
						}
					}
					if prior == "historical" {
						if err = s.RecordDeviceUpdateCheck(ctx, id, "7.25", "7.25", "testing", "", "", false); err != nil {
							t.Fatal(err)
						}
					}
					d := domain.Device{OSVersion: "7.25", FirmwareCurrent: next.current, FirmwareAvailable: next.bundle}
					if path == "facts" {
						err = s.RecordDeviceFacts(ctx, id, d, next.unsupported)
					} else {
						err = s.RecordDeviceVersions(ctx, id, d, next.unsupported)
					}
					if err != nil {
						t.Fatal(err)
					}
					got, err := s.GetDevice(ctx, id)
					last := ""
					if prior != "unknown" && next.name == "missing" {
						last = "7.24"
					}
					if err != nil || got.FirmwareCurrent != next.current || got.FirmwareAvailable != next.bundle || got.FirmwareLastKnown != last {
						t.Fatalf("got current %q, bundle %q, history %q, error %v", got.FirmwareCurrent, got.FirmwareAvailable, got.FirmwareLastKnown, err)
					}
				})
			}
		}
	}
}
