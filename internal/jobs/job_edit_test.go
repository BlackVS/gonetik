package jobs

import (
	"context"
	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
	"github.com/robfig/cron/v3"
	"testing"
)

func TestEditedScheduleReconcilesTargetsAndCadence(t *testing.T) {
	e, st := testEngine(t, &fakeDialer{session: &fakeSession{}}, nil)
	ctx := context.Background()
	first, err := st.CreateDevice(ctx, domain.Device{Name: "first", Address: "x"})
	if err != nil {
		t.Fatal(err)
	}
	second, err := st.CreateDevice(ctx, domain.Device{Name: "second", Address: "y"})
	if err != nil {
		t.Fatal(err)
	}
	id, err := st.CreateJobDef(ctx, domain.JobDefinition{Name: "before", Kind: domain.JobFacts, CronExpr: "@daily", Targets: domain.TargetSelector{Devices: []int64{first}}, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	cr := cron.New()
	e.reloadSchedules(ctx, cr)
	old := e.schedules[id].entryID
	def, _ := st.JobDefByID(ctx, id)
	version := sqlite.JobDefinitionVersion(def)
	def.Name = "after"
	def.CronExpr = "@weekly"
	def.Targets.Devices = []int64{second}
	if err = st.EditJobDef(ctx, def, version); err != nil {
		t.Fatal(err)
	}
	e.reloadSchedules(ctx, cr)
	ent := e.schedules[id]
	if ent.entryID == old || cr.Entry(old).ID != 0 || len(cr.Entries()) != 1 {
		t.Fatal("old schedule was not replaced")
	}
	if ent.fingerprint != scheduleFingerprint(def) {
		t.Fatal("new cadence not registered")
	}
	cr.Entry(ent.entryID).Job.Run()
	runs, err := st.ListRuns(ctx, 10)
	if err != nil || len(runs) != 1 || runs[0].DeviceID != second || runs[0].DefinitionID != id {
		t.Fatalf("targets: %+v %v", runs, err)
	}
}
