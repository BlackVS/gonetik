package sqlite

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/BlackVS/gonetik/internal/domain"
)

func conversionFixture(t *testing.T) (*Store, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "gonetik.db")
	s, err := OpenEdition(path, "pro")
	if err != nil {
		t.Fatal(err)
	}
	statements := []string{
		`INSERT INTO users(username,password_hash,role,created_at,updated_at,totp_confirmed,totp_seed_sealed) VALUES('operator','$argon2id$fixture','admin','now','now',1,X'010203')`,
		`INSERT INTO job_definitions(name,kind,cron_expr,params) VALUES('External copy','external_copy','0 5 * * 0','{"retained":"value"}')`,
		`INSERT INTO job_definitions(name,kind,cron_expr) VALUES('Report','report','0 6 * * 0')`,
		`INSERT INTO job_definitions(name,kind,cron_expr) VALUES('Local backup','config_backup','0 7 * * 0')`,
		`INSERT INTO s3_destinations(name,revision,sealed) VALUES('storage',1,X'040506')`,
		`INSERT INTO s3_monitoring(destination_id,enabled,last_success,alerts) VALUES(1,1,'historical evidence',1)`,
		`INSERT INTO s3_alerts(destination_id,revision,generation,recipient,category,state,created_at,next_at) VALUES(1,1,1,'email:fixture','access','failed',1,1)`,
	}
	for _, q := range statements {
		if _, err := s.db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	s.Close()
	s, err = OpenForRotation(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s, path
}

func TestEditionConversionPreservesStateAndDoesNotResume(t *testing.T) {
	s, path := conversionFixture(t)
	ctx := context.Background()
	if _, err := s.db.Exec(`INSERT INTO job_definitions(name,kind,cron_expr,params) VALUES('Forwarders','dns_forwarders','0 8 * * 0','{"probe":"keep"}')`); err != nil {
		t.Fatal(err)
	}
	lo, hi := SupportedSchemaRange()
	plan, err := InspectEditionState(ctx, s.db, "pro", "home", lo, hi, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Schedules) != 3 || plan.Schedules[2].Kind != "dns_forwarders" || plan.StorageMonitors != 1 || plan.PendingStorage != 1 {
		t.Fatalf("preview: %+v", plan)
	}
	if _, err = ApplyEditionState(ctx, s.db, nil, plan, lo, hi, true); err == nil {
		t.Fatal("conversion without exclusive owner")
	}
	if _, err = s.db.Exec(`UPDATE job_definitions SET cron_expr='0 9 * * 0' WHERE kind='dns_forwarders'`); err != nil {
		t.Fatal(err)
	}
	if unchanged, err := ApplyEditionState(ctx, s.db, s.owner, plan, lo, hi, true); err == nil || !unchanged {
		t.Fatal("changed forwarder schedule escaped preview", err)
	}
	plan, err = InspectEditionState(ctx, s.db, "pro", "home", lo, hi, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = ApplyEditionState(ctx, s.db, s.owner, plan, lo, hi, true); err != nil {
		t.Fatal(err)
	}
	var enabled int
	if err = s.db.QueryRow(`SELECT sum(enabled) FROM job_definitions`).Scan(&enabled); err != nil || enabled != 1 {
		t.Fatal(enabled, err)
	}
	var sealed []byte
	if err = s.db.QueryRow(`SELECT sealed FROM s3_destinations`).Scan(&sealed); err != nil || string(sealed) != string([]byte{4, 5, 6}) {
		t.Fatal("sealed settings changed", err)
	}
	var evidence string
	if err = s.db.QueryRow(`SELECT last_success FROM s3_monitoring`).Scan(&evidence); err != nil || evidence != "historical evidence" {
		t.Fatal("lost evidence", err)
	}
	var delivery string
	if err = s.db.QueryRow(`SELECT delivery_state FROM s3_alerts`).Scan(&delivery); err != nil || delivery != "suspended" {
		t.Fatal(delivery, err)
	}
	back, err := InspectEditionState(ctx, s.db, "home", "pro", lo, hi, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = ApplyEditionState(ctx, s.db, s.owner, back, lo, hi, true); err != nil {
		t.Fatal(err)
	}
	if err = s.db.QueryRow(`SELECT sum(enabled) FROM job_definitions`).Scan(&enabled); err != nil || enabled != 1 {
		t.Fatal("replayed schedules", enabled, err)
	}
	if err = s.db.QueryRow(`SELECT enabled FROM s3_monitoring`).Scan(&enabled); err != nil || enabled != 0 {
		t.Fatal("resumed monitoring", enabled, err)
	}
	if err = s.db.QueryRow(`SELECT delivery_state FROM s3_alerts`).Scan(&delivery); err != nil || delivery != "suspended" {
		t.Fatal("replayed alert", delivery, err)
	}
	var params string
	if err = s.db.QueryRow(`SELECT params FROM job_definitions WHERE kind='dns_forwarders' AND enabled=0`).Scan(&params); err != nil || params != `{"probe":"keep"}` {
		t.Fatal("lost forwarder schedule", err)
	}
	s.Close()
	if wrong, err := OpenEdition(path, "home"); err == nil {
		wrong.Close()
		t.Fatal("started wrong edition")
	}
}

func TestSuspendedCopyWatch(t *testing.T) {
	for _, mode := range []string{"watched", "history only"} {
		t.Run(mode, func(t *testing.T) {
			s, _ := conversionFixture(t)
			ctx := context.Background()
			device, err := s.CreateDevice(ctx, domain.Device{Name: "fixture", Address: "fixture"})
			if err != nil {
				t.Fatal(err)
			}
			id, err := s.CreateJobDef(ctx, domain.JobDefinition{Name: "copy", Kind: domain.JobExternalCopy, Enabled: true, CronExpr: "CRON_TZ=UTC * * * * *", Targets: domain.TargetSelector{Devices: []int64{device}}, Params: map[string]string{"destination_id": "1"}})
			if err != nil {
				t.Fatal(err)
			}
			def, err := s.JobDefByID(ctx, id)
			if err != nil {
				t.Fatal(err)
			}
			at := time.Date(2026, 11, 6, 10, 0, 0, 0, time.UTC)
			stamp := at.Format(time.RFC3339)
			if _, err = s.db.Exec(`INSERT INTO job_runs(id,device_id,definition_id,kind,state,queued_at,finished_at) VALUES(1,?,?,'external_copy','succeeded',?,?)`, device, id, stamp, stamp); err != nil {
				t.Fatal(err)
			}
			if _, err = s.db.Exec(`INSERT INTO external_copies(run_id,device_id,definition_id,destination_id,operation_id,intent,closed,transfer_receipt)
				VALUES(1,?,?,1,'fixture',json_object('scheduled',1,'definition_version',?),1,'receipt')`, device, id, JobDefinitionVersion(def)); err != nil {
				t.Fatal(err)
			}
			check := func(minutes, want int) {
				t.Helper()
				budgets := map[domain.JobKind]time.Duration{domain.JobExternalCopy: time.Minute, domain.JobConfigBackup: time.Minute}
				if err := s.ReconcileBackupOverdue(ctx, at.Add(time.Duration(minutes)*time.Minute), budgets); err != nil {
					t.Fatal(err)
				}
				var n int
				if err := s.db.QueryRow("SELECT count(*) FROM backup_alerts WHERE definition_id=?", id).Scan(&n); err != nil || n != want {
					t.Fatalf("minute %d: got %d alerts, want %d: %v", minutes, n, want, err)
				}
			}
			if mode == "watched" {
				check(0, 0)
			}
			// No monitoring tick in Home before returning to Pro.
			lo, hi := SupportedSchemaRange()
			for _, pair := range [][2]string{{"pro", "home"}, {"home", "pro"}} {
				plan, err := InspectEditionState(ctx, s.db, pair[0], pair[1], lo, hi, true)
				if err != nil {
					t.Fatal(err)
				}
				if _, err = ApplyEditionState(ctx, s.db, s.owner, plan, lo, hi, true); err != nil {
					t.Fatal(err)
				}
			}
			def, err = s.JobDefByID(ctx, id)
			if err != nil || def.Enabled {
				t.Fatal("copy resumed", err)
			}
			if err = s.SetExternalCopyEnabled(ctx, id, JobDefinitionVersion(def), true, 1, 1); err != nil {
				t.Fatal(err)
			}
			check(10, 0)
			check(13, 1)
			var receipt string
			if err = s.db.QueryRow("SELECT transfer_receipt FROM external_copies WHERE run_id=1 AND closed=1").Scan(&receipt); err != nil || receipt != "receipt" {
				t.Fatal("lost copy history", err)
			}
		})
	}
}

func TestEditionConversionRejectsChangedPlanAndCustody(t *testing.T) {
	s, _ := conversionFixture(t)
	ctx := context.Background()
	lo, hi := SupportedSchemaRange()
	plan, err := InspectEditionState(ctx, s.db, "pro", "home", lo, hi, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.db.Exec(`UPDATE job_definitions SET params='{"changed":true}' WHERE kind='external_copy'`); err != nil {
		t.Fatal(err)
	}
	if unchanged, err := ApplyEditionState(ctx, s.db, s.owner, plan, lo, hi, true); err == nil || !unchanged {
		t.Fatal("accepted stale plan")
	}
	if _, err = s.db.Exec(`INSERT INTO external_copies(run_id,device_id,definition_id,destination_id,operation_id,intent) VALUES(1,1,1,1,'fixture','{}')`); err != nil {
		t.Fatal(err)
	}
	if _, err = InspectEditionState(ctx, s.db, "pro", "home", lo, hi, true); err == nil {
		t.Fatal("ignored unresolved custody")
	}
}

func TestEditionConversionRollsBackSuspensionOnFailure(t *testing.T) {
	s, _ := conversionFixture(t)
	ctx := context.Background()
	lo, hi := SupportedSchemaRange()
	plan, err := InspectEditionState(ctx, s.db, "pro", "home", lo, hi, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.db.Exec(`CREATE TRIGGER reject_conversion BEFORE INSERT ON audit_log WHEN NEW.action='edition.transition' BEGIN SELECT RAISE(ABORT,'fixture'); END`); err != nil {
		t.Fatal(err)
	}
	if unchanged, err := ApplyEditionState(ctx, s.db, s.owner, plan, lo, hi, true); err == nil || !unchanged {
		t.Fatal("ignored failed transaction")
	}
	after, err := InspectEditionState(ctx, s.db, "pro", "home", lo, hi, true)
	if err != nil || after.Digest != plan.Digest {
		t.Fatal("partial mutation", after, err)
	}
}

func TestUnknownSchemaRefusedBeforeMigration(t *testing.T) {
	s, path := conversionFixture(t)
	if _, err := s.db.Exec(`INSERT INTO schema_migrations VALUES('9999_future','now')`); err != nil {
		t.Fatal(err)
	}
	s.Close()
	if opened, err := OpenEdition(path, "pro"); err == nil {
		opened.Close()
		t.Fatal("accepted newer unknown schema")
	}
}

func TestEditionConversionRejectsReplacementDelivery(t *testing.T) {
	s, _ := conversionFixture(t)
	ctx := context.Background()
	lo, hi := SupportedSchemaRange()
	plan, err := InspectEditionState(ctx, s.db, "pro", "home", lo, hi, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.db.Exec(`UPDATE s3_alerts SET recipient='email:replacement'`); err != nil {
		t.Fatal(err)
	}
	if unchanged, err := ApplyEditionState(ctx, s.db, s.owner, plan, lo, hi, true); err == nil || !unchanged {
		t.Fatal("accepted changed recipient with identical delivery count")
	}
	var edition string
	if err = s.db.QueryRow(`SELECT edition FROM installation_edition`).Scan(&edition); err != nil || edition != "pro" {
		t.Fatal("rejected preview changed edition", err)
	}
}

func TestConversionWebhookLease(t *testing.T) {
	for _, dest := range []string{"webhook", "webhook:v1:fixture"} {
		t.Run(dest, func(t *testing.T) {
			s, _ := conversionFixture(t)
			device, def := alertFixture(t, s)
			finishAlertRun(t, s, device, def, domain.JobConfigBackup, domain.JobFailed)
			ctx := context.Background()
			if err := s.RouteBackupAlerts(ctx, []string{dest}); err != nil {
				t.Fatal(err)
			}
			lo, hi := SupportedSchemaRange()
			plan, err := InspectEditionState(ctx, s.db, "pro", "home", lo, hi, true)
			if err != nil || plan.PendingWebhook != 1 {
				t.Fatal(plan, err)
			}
			if _, err = s.ClaimBackupAlertDelivery(ctx, dest, "sender", time.Now().Add(time.Second)); err != nil {
				t.Fatal(err)
			}
			unchanged, err := ApplyEditionState(ctx, s.db, s.owner, plan, lo, hi, true)
			if !unchanged || err == nil {
				t.Fatal("active lease must roll back", err)
			}
			if _, err = s.db.Exec("UPDATE backup_alert_deliveries SET lease_until='2000-01-01T00:00:00Z'"); err != nil {
				t.Fatal(err)
			}
			if unchanged, err = ApplyEditionState(ctx, s.db, s.owner, plan, lo, hi, true); err != nil || unchanged {
				t.Fatal(err)
			}
			rows, err := s.ListBackupAlertDeliveries(ctx, 10)
			if err != nil || len(rows) != 1 || rows[0].DeliveryState != "suspended" {
				t.Fatal(rows, err)
			}
		})
	}
}

func TestConversionUncertainTransaction(t *testing.T) {
	for _, action := range []string{"rollback", "commit"} {
		t.Run(action, func(t *testing.T) {
			s, _ := conversionFixture(t)
			ctx := context.Background()
			lo, hi := SupportedSchemaRange()
			plan, err := InspectEditionState(ctx, s.db, "pro", "home", lo, hi, true)
			if err != nil {
				t.Fatal(err)
			}
			// Force the explicit Rollback call to fail, or defer a constraint until Commit.
			sql := "CREATE TRIGGER abort_conversion BEFORE UPDATE ON installation_edition BEGIN SELECT RAISE(ROLLBACK,'fixture'); END"
			if action == "commit" {
				sql = "CREATE TABLE deferred_failure(id INTEGER REFERENCES users(id) DEFERRABLE INITIALLY DEFERRED); CREATE TRIGGER fail_commit BEFORE UPDATE ON installation_edition BEGIN INSERT INTO deferred_failure VALUES(-1); END"
			}
			if _, err = s.db.Exec(sql); err != nil {
				t.Fatal(err)
			}
			if unchanged, err := ApplyEditionState(ctx, s.db, s.owner, plan, lo, hi, true); err == nil || unchanged {
				t.Fatalf("uncertain %s: unchanged=%t err=%v", action, unchanged, err)
			}
		})
	}
}

func TestConversionLeaseBoundaries(t *testing.T) {
	ctx := context.Background()
	lo, hi := SupportedSchemaRange()
	for _, queue := range []string{"security", "storage"} {
		t.Run(queue, func(t *testing.T) {
			s, _ := conversionFixture(t)
			device, _ := alertFixture(t, s)
			if queue == "security" {
				if _, err := s.db.Exec("INSERT INTO security_deliveries(device_id,destination,lease_token,lease_until) VALUES(?,'webhook:fixture','sender','2099-01-01T00:00:00.000000000Z')", device); err != nil {
					t.Fatal(err)
				}
			} else {
				if _, err := s.db.Exec("UPDATE s3_alerts SET delivery_state='sending',recipient='webhook:fixture',lease_owner='sender',lease_until=4070908800"); err != nil {
					t.Fatal(err)
				}
			}
			plan, err := InspectEditionState(ctx, s.db, "pro", "home", lo, hi, true)
			if err != nil {
				t.Fatal(err)
			}
			unchanged, err := ApplyEditionState(ctx, s.db, s.owner, plan, lo, hi, true)
			if queue == "security" {
				if !unchanged || err == nil {
					t.Fatal("live security lease", err)
				}
				if _, err = s.db.Exec("UPDATE security_deliveries SET lease_until='2000-01-01T00:00:00.000000000Z'"); err != nil {
					t.Fatal(err)
				}
				unchanged, err = ApplyEditionState(ctx, s.db, s.owner, plan, lo, hi, true)
			}
			if err != nil || unchanged {
				t.Fatal("conversion did not complete", err)
			}
			var state string
			if err = s.db.QueryRow("SELECT delivery_state FROM s3_alerts").Scan(&state); err != nil || state != "suspended" {
				t.Fatal(state, err)
			}
		})
	}
}

func TestConversionCancelledBeforeBegin(t *testing.T) {
	s, _ := conversionFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	lo, hi := SupportedSchemaRange()
	if unchanged, err := ApplyEditionState(ctx, s.db, s.owner, EditionPlan{}, lo, hi, true); !unchanged || err == nil {
		t.Fatal(unchanged, err)
	}
}

func TestConversionDeliveryCompletedAfterPreview(t *testing.T) {
	s, _ := conversionFixture(t)
	ctx := context.Background()
	lo, hi := SupportedSchemaRange()
	preview := func() EditionPlan {
		t.Helper()
		plan, err := InspectEditionState(ctx, s.db, "pro", "home", lo, hi, true)
		if err != nil {
			t.Fatal(err)
		}
		return plan
	}
	plan := preview()
	if _, err := s.db.Exec("UPDATE s3_alerts SET delivery_state='sent'"); err != nil {
		t.Fatal(err)
	}
	if unchanged, err := ApplyEditionState(ctx, s.db, s.owner, plan, lo, hi, true); !unchanged || err == nil {
		t.Fatal("delivery change did not refuse cleanly", err)
	}
	if unchanged, err := ApplyEditionState(ctx, s.db, s.owner, preview(), lo, hi, true); unchanged || err != nil {
		t.Fatal("new preview rejected", err)
	}
	var state string
	if err := s.db.QueryRow("SELECT delivery_state FROM s3_alerts").Scan(&state); err != nil || state != "sent" {
		t.Fatal(state, err)
	}
}
