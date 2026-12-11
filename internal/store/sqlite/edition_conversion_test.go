package sqlite

import (
	"context"
	"path/filepath"
	"testing"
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
	lo, hi := SupportedSchemaRange()
	plan, err := InspectEditionState(ctx, s.db, "pro", "home", lo, hi, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Schedules) != 2 || plan.StorageMonitors != 1 || plan.PendingStorage != 1 {
		t.Fatalf("preview: %+v", plan)
	}
	if err = ApplyEditionState(ctx, s.db, nil, plan, lo, hi, true); err == nil {
		t.Fatal("conversion without exclusive owner")
	}
	if err = ApplyEditionState(ctx, s.db, s.owner, plan, lo, hi, true); err != nil {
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
	if err = ApplyEditionState(ctx, s.db, s.owner, back, lo, hi, true); err != nil {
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
	s.Close()
	if wrong, err := OpenEdition(path, "home"); err == nil {
		wrong.Close()
		t.Fatal("started wrong edition")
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
	if err = ApplyEditionState(ctx, s.db, s.owner, plan, lo, hi, true); err == nil {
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
	if err = ApplyEditionState(ctx, s.db, s.owner, plan, lo, hi, true); err == nil {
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
	if err = ApplyEditionState(ctx, s.db, s.owner, plan, lo, hi, true); err == nil {
		t.Fatal("accepted changed recipient with identical delivery count")
	}
	var edition string
	if err = s.db.QueryRow(`SELECT edition FROM installation_edition`).Scan(&edition); err != nil || edition != "pro" {
		t.Fatal("rejected preview changed edition", err)
	}
}
