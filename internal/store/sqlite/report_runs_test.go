package sqlite

import (
	"context"
	"sync"
	"testing"

	"github.com/BlackVS/gonetik/internal/domain"
)

func TestReportAdmissionConcurrentAndLiteralSelectors(t *testing.T) {
	st := openTest(t)
	ctx := context.Background()
	first, err := st.CreateDevice(ctx, domain.Device{Name: "one", Address: "unreachable", Tags: []string{"branch, east"}})
	if err != nil {
		t.Fatal(err)
	}
	second, err := st.CreateDevice(ctx, domain.Device{Name: "two", Address: "unreachable"})
	if err != nil {
		t.Fatal(err)
	}
	group, err := st.CreateGroup(ctx, "literal, group", false)
	if err != nil {
		t.Fatal(err)
	}
	if err = st.AddGroupMember(ctx, group, second); err != nil {
		t.Fatal(err)
	}
	id, err := st.CreateJobDef(ctx, domain.JobDefinition{Name: "report", Kind: domain.JobReport, CronExpr: "CRON_TZ=UTC 0 5 * * 1", Enabled: true, Targets: domain.TargetSelector{Tags: []string{"branch, east"}, Groups: []string{"literal, group"}}, Params: map[string]string{"sections": "backups", "recipients": "operator@example.test"}})
	if err != nil {
		t.Fatal(err)
	}
	d, _ := st.JobDefByID(ctx, id)
	var wg sync.WaitGroup
	for n := 0; n < 8; n++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, _, err := st.EnqueueReport(ctx, id, JobDefinitionVersion(d), true); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	runs, err := st.ListRuns(ctx, 10)
	if err != nil || len(runs) != 1 {
		t.Fatalf("runs: %v %v", runs, err)
	}
	intent, _, err := st.ReportRun(ctx, runs[0].ID)
	if err != nil || len(intent.Devices) != 2 || intent.Devices[0] != first || intent.Devices[1] != second || len(intent.Identities) != 2 {
		t.Fatalf("scope: %+v %v", intent, err)
	}
	if err = st.SetReportEnabled(ctx, id, JobDefinitionVersion(d), false); err != nil {
		t.Fatal(err)
	}
	if err = st.SetReportEnabled(ctx, id, JobDefinitionVersion(d), true); err == nil {
		t.Fatal("stale confirmation enabled report")
	}
}
