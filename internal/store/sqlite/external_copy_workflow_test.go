package sqlite

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/BlackVS/gonetik/internal/domain"
)

func TestEditExternalCopyPreservesAdmittedIntent(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		for _, running := range []bool{false, true} {
			t.Run(fmt.Sprintf("enabled=%t/running=%t", enabled, running), func(t *testing.T) {
				s, device, destination, intent := copyFixture(t)
				ctx := context.Background()
				id, err := s.CreateJobDef(ctx, domain.JobDefinition{Name: "Original copies", Kind: domain.JobExternalCopy, CronExpr: "CRON_TZ=UTC 20 1 * * 0", Targets: domain.TargetSelector{Devices: []int64{device}}, Params: map[string]string{"destination_id": fmt.Sprint(destination), "kinds": "binary", "minimum_days": "7"}, Enabled: enabled})
				if err != nil {
					t.Fatal(err)
				}
				def, _ := s.JobDefByID(ctx, id)
				version := JobDefinitionVersion(def)
				intent.DefinitionVersion, intent.Scheduled = version, enabled
				run, _, err := s.EnqueueExternalCopy(ctx, device, id, destination, 1, intent)
				if err != nil {
					t.Fatal(err)
				}
				if running {
					if ok, err := s.AcquireDeviceLock(ctx, device, "editor-test", time.Hour); err != nil || !ok {
						t.Fatal(ok, err)
					}
					if _, err = s.MarkRunning(ctx, run); err != nil {
						t.Fatal(err)
					}
					if _, err = s.BeginExternalCopy(ctx, run, "editor-test"); err != nil {
						t.Fatal(err)
					}
				}
				before, _ := s.ExternalCopy(ctx, run)
				oldJSON, _ := json.Marshal(before)
				def.Name, def.CronExpr, def.Enabled = "Updated copies", "CRON_TZ=UTC 30 2 * * 0", !enabled
				def.Params = map[string]string{"destination_id": fmt.Sprint(destination), "kinds": "plain,binary", "minimum_days": "14"}
				if err = s.EditJobDef(ctx, def, version); err != nil {
					t.Fatal(err)
				}
				saved, _ := s.JobDefByID(ctx, id)
				if saved.Enabled != enabled || saved.Name != def.Name || saved.CronExpr != def.CronExpr || saved.Params["minimum_days"] != "14" {
					t.Fatal("edit changed schedule state or lost recipe", saved)
				}
				after, _ := s.ExternalCopy(ctx, run)
				newJSON, _ := json.Marshal(after)
				if string(oldJSON) != string(newJSON) {
					t.Fatal("edit mutated an admitted run")
				}
				if err = s.EditJobDef(ctx, def, version); !errors.Is(err, ErrJobEditConflict) {
					t.Fatal("stale edit accepted", err)
				}
				if _, _, err = s.EnqueueExternalCopy(ctx, device, id, destination, 1, intent); !errors.Is(err, ErrJobEditConflict) {
					t.Fatal("stale admission accepted", err)
				}
			})
		}
	}
}

func TestCopyWorkflowProvenanceAndIncidents(t *testing.T) {
	s, device, destination, intent := copyFixture(t)
	ctx := context.Background()
	id, err := s.CreateJobDef(ctx, domain.JobDefinition{Name: "copy", Kind: domain.JobExternalCopy, CronExpr: "CRON_TZ=UTC * * * * *", Targets: domain.TargetSelector{Devices: []int64{device}}, Params: map[string]string{"destination_id": fmt.Sprint(destination)}, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	def, _ := s.JobDefByID(ctx, id)
	intent.DefinitionVersion = JobDefinitionVersion(def)
	intent.Scheduled = true
	if err = s.SetJobDefEnabled(ctx, id, true); err == nil {
		t.Fatal("generic activation bypass")
	}
	stale := intent
	stale.DefinitionVersion = "stale"
	if _, _, err = s.EnqueueExternalCopy(ctx, device, id, destination, 1, stale); !errors.Is(err, ErrJobEditConflict) {
		t.Fatal("stale admission", err)
	}
	if ok, err := s.AcquireDeviceLock(ctx, device, "owner", time.Hour); err != nil || !ok {
		t.Fatal(ok, err)
	}
	finish := func(scheduled bool, state domain.JobState) {
		t.Helper()
		intent.Scheduled = scheduled
		run, _, err := s.EnqueueExternalCopy(ctx, device, id, destination, 1, intent)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = s.MarkRunning(ctx, run); err != nil {
			t.Fatal(err)
		}
		c, err := s.BeginExternalCopy(ctx, run, "owner")
		if err != nil {
			t.Fatal(err)
		}
		if state == domain.JobSucceeded {
			c.Phase = "verified"
			c.TransferReceipt = `{"verified_at":"2026-11-06T00:00:00Z"}`
			if err = s.SaveExternalCopy(ctx, c, "owner"); err != nil {
				t.Fatal(err)
			}
		}
		if err = s.FinishExternalCopy(ctx, c, "owner", state, time.Time{}); err != nil {
			t.Fatal(err)
		}
	}
	count := func(want int) {
		t.Helper()
		var n int
		if err := s.db.QueryRow(`SELECT COUNT(*) FROM backup_alerts`).Scan(&n); err != nil || n != want {
			t.Fatal("events", n, want, err)
		}
	}
	finish(true, domain.JobFailed)
	count(1)
	finish(true, domain.JobFailed)
	count(1)
	finish(false, domain.JobSucceeded)
	count(1)
	var failed bool
	if err = s.db.QueryRow(`SELECT failed FROM backup_alert_state WHERE definition_id=?`, id).Scan(&failed); err != nil || !failed {
		t.Fatal("manual cleared incident", failed, err)
	}
	finish(true, domain.JobSucceeded)
	count(2)
	finish(true, domain.JobSucceeded)
	count(2)
	if err = s.RouteBackupAlerts(ctx, []string{"webhook", "telegram:fixture"}); err != nil {
		t.Fatal(err)
	}
	var webhook int
	if err = s.db.QueryRow(`SELECT COUNT(*) FROM backup_alert_deliveries WHERE destination='webhook'`).Scan(&webhook); err != nil || webhook != 0 {
		t.Fatal("external copies used webhook fallback", webhook, err)
	}
}

func TestCopyWorkflowUnavailableTargetsRemainRemovable(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	destination, err := s.SaveS3Destination(ctx, 0, 0, "target fixture", "admin", func(int64) ([]byte, error) { return []byte("sealed"), nil })
	if err != nil {
		t.Fatal(err)
	}
	id, err := s.CreateJobDef(ctx, domain.JobDefinition{Name: "old targets", Kind: domain.JobExternalCopy, Params: map[string]string{"destination_id": fmt.Sprint(destination)}, Targets: domain.TargetSelector{Devices: []int64{800, 801}, Groups: []string{"missing-a", "missing-b"}}})
	if err != nil {
		t.Fatal(err)
	}
	choices, n, err := s.CopyDefinitionTargetChoices(ctx, id, "devices", "", 25, 0)
	if err != nil || n != 2 || len(choices) != 2 {
		t.Fatal(choices, n, err)
	}
	def, _ := s.JobDefByID(ctx, id)
	version := JobDefinitionVersion(def)
	def.Targets.Devices = def.Targets.Devices[1:]
	if err = s.EditJobDef(ctx, def, version); err != nil {
		t.Fatal("could not remove one stale target", err)
	}
	def, _ = s.JobDefByID(ctx, id)
	version = JobDefinitionVersion(def)
	def.Targets.Devices = append(def.Targets.Devices, 999)
	if err = s.EditJobDef(ctx, def, version); !errors.Is(err, ErrJobTargetMissing) {
		t.Fatal("new missing target accepted", err)
	}
}

func TestCopyWorkflowRenameResetsDeadlineGeneration(t *testing.T) {
	s, device, destination, _ := copyFixture(t)
	ctx := context.Background()
	id, err := s.CreateJobDef(ctx, domain.JobDefinition{Name: "before rename", Kind: domain.JobExternalCopy, CronExpr: "CRON_TZ=UTC * * * * *", Targets: domain.TargetSelector{Devices: []int64{device}}, Params: map[string]string{"destination_id": fmt.Sprint(destination)}, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 11, 6, 10, 0, 0, 0, time.UTC)
	budgets := map[domain.JobKind]time.Duration{domain.JobExternalCopy: time.Minute}
	if err = s.ReconcileBackupOverdue(ctx, at, budgets); err != nil {
		t.Fatal(err)
	}
	def, _ := s.JobDefByID(ctx, id)
	if err = s.SetExternalCopyEnabled(ctx, id, JobDefinitionVersion(def), false, destination, 1); err != nil {
		t.Fatal(err)
	}
	def, _ = s.JobDefByID(ctx, id)
	version := JobDefinitionVersion(def)
	def.Name = "after rename"
	if err = s.EditJobDef(ctx, def, version); err != nil {
		t.Fatal(err)
	}
	def, _ = s.JobDefByID(ctx, id)
	if err = s.SetExternalCopyEnabled(ctx, id, JobDefinitionVersion(def), true, destination, 1); err != nil {
		t.Fatal(err)
	}
	if err = s.ReconcileBackupOverdue(ctx, at.Add(3*time.Minute), budgets); err != nil {
		t.Fatal(err)
	}
	var n int
	if err = s.db.QueryRow(`SELECT COUNT(*) FROM backup_alerts`).Scan(&n); err != nil || n != 0 {
		t.Fatal("old generation produced overdue", n, err)
	}
	if err = s.ReconcileBackupOverdue(ctx, at.Add(5*time.Minute), budgets); err != nil {
		t.Fatal(err)
	}
	if err = s.db.QueryRow(`SELECT COUNT(*) FROM backup_alerts`).Scan(&n); err != nil || n != 1 {
		t.Fatal("new generation not watched", n, err)
	}
}

func TestCopyWorkflowTargetsAndOverdueIgnoreManual(t *testing.T) {
	s, device, destination, intent := copyFixture(t)
	ctx := context.Background()
	empty, err := s.ResolveCopyTargets(ctx, domain.TargetSelector{})
	if err != nil || len(empty) != 0 {
		t.Fatal("empty selection", empty, err)
	}
	for i := 0; i < 30; i++ {
		if _, err = s.CreateDevice(ctx, domain.Device{Name: fmt.Sprintf("fleet-%02d", i), Address: fmt.Sprintf("192.0.2.%d", i+2), Driver: "routeros", Tags: []string{"fleet"}}); err != nil {
			t.Fatal(err)
		}
	}
	choices, total, err := s.CopyTargetChoices(ctx, "devices", "fleet", 25, 25)
	if err != nil || total != 30 || len(choices) != 5 {
		t.Fatal("pagination", len(choices), total, err)
	}
	ids, err := s.ResolveCopyTargets(ctx, domain.TargetSelector{Tags: []string{"fleet"}, Devices: []int64{device, device}})
	if err != nil || len(ids) != 31 {
		t.Fatal("union", len(ids), err)
	}
	defID, err := s.CreateJobDef(ctx, domain.JobDefinition{Name: "copy", Kind: domain.JobExternalCopy, CronExpr: "CRON_TZ=UTC * * * * *", Params: map[string]string{"destination_id": fmt.Sprint(destination)}, Targets: domain.TargetSelector{Devices: []int64{device}}, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	def, _ := s.JobDefByID(ctx, defID)
	intent.DefinitionVersion = JobDefinitionVersion(def)
	at := time.Date(2026, 11, 6, 10, 0, 0, 0, time.UTC)
	budgets := map[domain.JobKind]time.Duration{domain.JobExternalCopy: time.Minute}
	if err = s.ReconcileBackupOverdue(ctx, at, budgets); err != nil {
		t.Fatal(err)
	}
	run, _, err := s.EnqueueExternalCopy(ctx, device, defID, destination, 1, intent)
	if err != nil {
		t.Fatal(err)
	}
	// Even a successful manual copy after the due slot must not satisfy it.
	if _, err = s.db.Exec(`UPDATE job_runs SET state='succeeded',finished_at=? WHERE id=?`, at.Add(2*time.Minute).Format(time.RFC3339), run); err != nil {
		t.Fatal(err)
	}
	if err = s.ReconcileBackupOverdue(ctx, at.Add(3*time.Minute), budgets); err != nil {
		t.Fatal(err)
	}
	var n int
	if err = s.db.QueryRow(`SELECT COUNT(*) FROM backup_alerts WHERE event_type='backup_overdue' AND backup_type='external_copy'`).Scan(&n); err != nil || n != 1 {
		t.Fatal("missing overdue", n, err)
	}
}
