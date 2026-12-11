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
	// Ordinary inventory refresh after an out-of-band upgrade does not rewrite
	// the old offer. Both consumers must nevertheless stop offering it.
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
