package sqlite

import (
	"context"
	"github.com/BlackVS/gonetik/internal/domain"
	"testing"
	"time"
)

func TestConfigCheckDeadlineUsesMatchingCollectionCadence(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	id, err := s.CreateDevice(ctx, domain.Device{Name: "router", Address: "unused"})
	if err != nil {
		t.Fatal(err)
	}
	collected := time.Date(2026, 11, 30, 5, 1, 0, 0, time.UTC)
	until, err := s.ConfigCheckValidUntil(ctx, id, false, collected)
	if err != nil || !until.Equal(collected.Add(24*time.Hour)) {
		t.Fatalf("fallback %v %v", until, err)
	}
	add := func(cron string, sensitive bool) {
		t.Helper()
		params := map[string]string{}
		if sensitive {
			params["sensitive"] = "true"
		}
		_, err := s.CreateJobDef(ctx, domain.JobDefinition{Name: cron, Kind: domain.JobConfigBackup, Enabled: true, CronExpr: cron, Params: params, Targets: domain.TargetSelector{Devices: []int64{id}}})
		if err != nil {
			t.Fatal(err)
		}
	}
	add("CRON_TZ=UTC 0 5 * * 0", false)
	add("CRON_TZ=UTC 0 * * * *", true)
	until, err = s.ConfigCheckValidUntil(ctx, id, false, collected)
	want := time.Date(2026, 12, 6, 5, 0, 0, 0, time.UTC)
	if err != nil || !until.Equal(want) {
		t.Fatalf("weekly mode deadline %v want %v: %v", until, want, err)
	}
	add("CRON_TZ=UTC 0 5 * * *", false)
	until, err = s.ConfigCheckValidUntil(ctx, id, false, collected)
	want = time.Date(2026, 12, 1, 5, 0, 0, 0, time.UTC)
	if err != nil || !until.Equal(want) {
		t.Fatalf("earliest deadline %v want %v: %v", until, want, err)
	}
}
