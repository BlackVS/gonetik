package sqlite

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/BlackVS/gonetik/internal/domain"
)

func TestCopyCoverageScheduledAndManualEvidence(t *testing.T) {
	s, device, destination, intent := copyFixture(t)
	ctx := context.Background()
	if err := s.db.QueryRow(`SELECT instance_id FROM devices WHERE id=?`, device).Scan(&intent.Device.InstanceID); err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC)
	id, err := s.CreateJobDef(ctx, domain.JobDefinition{Name: "Weekly copies", Kind: domain.JobExternalCopy, Enabled: true, CronExpr: "CRON_TZ=UTC 0 5 * * 0", Targets: domain.TargetSelector{Devices: []int64{device}}, Params: map[string]string{"destination_id": fmt.Sprint(destination), "kinds": "sensitive,binary"}})
	if err != nil {
		t.Fatal(err)
	}
	def, err := s.JobDefByID(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	intent.DefinitionVersion = JobDefinitionVersion(def)
	intent.Kinds = []string{"sensitive", "binary"}
	insert := func(scheduled bool, state string, verified time.Time) int64 {
		t.Helper()
		intent.Scheduled = scheduled
		body, _ := json.Marshal(intent)
		res, err := s.db.Exec(`INSERT INTO job_runs(device_id,definition_id,kind,state,queued_at) VALUES(?,?,'external_copy',?,?)`, device, id, state, at.Format(time.RFC3339))
		if err != nil {
			t.Fatal(err)
		}
		run, _ := res.LastInsertId()
		phase, receipt := "failed", ""
		if !verified.IsZero() {
			phase = "verified"
			r, _ := json.Marshal(map[string]any{"verified_at": verified, "retain_until": verified.Add(7 * 24 * time.Hour)})
			receipt = string(r)
		}
		_, err = s.db.Exec(`INSERT INTO external_copies(run_id,device_id,definition_id,destination_id,operation_id,intent,phase,transfer_receipt,closed) VALUES(?,?,?,?,?,?,?,?,1)`, run, device, id, destination, fmt.Sprintf("test-%d", run), string(body), phase, receipt)
		if err != nil {
			t.Fatal(err)
		}
		return run
	}
	read := func() CopyCoverage {
		t.Helper()
		all, err := s.ExternalCopyCoverage(ctx, at)
		if err != nil {
			t.Fatal(err)
		}
		if len(all[device]) != 1 {
			t.Fatal(all)
		}
		return all[device][0]
	}
	if c := read(); c.Status != "never_run" || c.DestinationID != destination {
		t.Fatal(c)
	}
	manual := insert(false, "succeeded", at.Add(-time.Hour))
	if c := read(); c.Status != "never_run" || c.VerifiedRun != manual || c.VerifiedKinds != "sensitive, binary" {
		t.Fatal(c)
	}
	failed := insert(true, "failed", time.Time{})
	if c := read(); c.Status != "failed" || c.LatestRun != failed || c.VerifiedRun != manual {
		t.Fatal(c)
	}
	manual = insert(false, "succeeded", at)
	if c := read(); c.Status != "failed" || c.VerifiedRun != manual {
		t.Fatal("manual copy concealed scheduled failure", c)
	}
	insert(true, "succeeded", at.Add(-24*time.Hour))
	if c := read(); c.Status != "current" || c.NextDue.Weekday() != time.Sunday {
		t.Fatal(c)
	}
	insert(true, "succeeded", at.Add(-8*24*time.Hour))
	if c := read(); c.Status != "overdue" {
		t.Fatal(c)
	}
	def.Enabled = false
	if _, err = s.db.Exec(`UPDATE job_definitions SET enabled=0 WHERE id=?`, id); err != nil {
		t.Fatal(err)
	}
	if c := read(); c.Status != "disabled" || c.VerifiedRun == 0 {
		t.Fatal(c)
	}
	if _, err = s.db.Exec(`UPDATE devices SET instance_id=lower(hex(randomblob(16))) WHERE id=?`, device); err != nil {
		t.Fatal(err)
	}
	if c := read(); c.VerifiedRun != 0 || c.LatestRun != 0 {
		t.Fatal("previous router incarnation supplied coverage", c)
	}
}

func TestCopyCoverageMissingScheduleBaseline(t *testing.T) {
	s, device, destination, _ := copyFixture(t)
	ctx := context.Background()
	at := time.Now().UTC()
	id, err := s.CreateJobDef(ctx, domain.JobDefinition{Name: "Missing", Kind: domain.JobExternalCopy, Enabled: true, CronExpr: "CRON_TZ=UTC 0 5 * * 0", Targets: domain.TargetSelector{Devices: []int64{device}}, Params: map[string]string{"destination_id": fmt.Sprint(destination)}})
	if err != nil {
		t.Fatal(err)
	}
	def, _ := s.JobDefByID(ctx, id)
	_, err = s.db.Exec(`INSERT INTO backup_schedule_watch(device_id,definition_id,fingerprint,anchor_at) VALUES(?,?,?,?)`, device, id, JobDefinitionVersion(def), at.Add(-8*24*time.Hour).Format(time.RFC3339))
	if err != nil {
		t.Fatal(err)
	}
	all, err := s.ExternalCopyCoverage(ctx, at)
	if err != nil {
		t.Fatal(err)
	}
	if all[device][0].Status != "overdue" {
		t.Fatal(all)
	}
	_, err = s.db.Exec(`UPDATE job_definitions SET cron_expr='CRON_TZ=UTC 0 6 * * 0' WHERE id=?`, id)
	if err != nil {
		t.Fatal(err)
	}
	all, err = s.ExternalCopyCoverage(ctx, at)
	if err != nil {
		t.Fatal(err)
	}
	if all[device][0].Status != "never_run" {
		t.Fatal("old baseline applied after edit", all)
	}
}
