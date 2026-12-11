package recoveryexport

import (
	"bytes"
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	modernsqlite "modernc.org/sqlite"

	"github.com/BlackVS/gonetik/internal/config"
	"github.com/BlackVS/gonetik/internal/secret"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
)

const normalizationOperation = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
const normalizationSnapshot = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

func normalizationFixture(t *testing.T) (*sql.DB, *secret.Box, config.Notifications) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "gonetik.db")
	box, err := secret.New(bytes.Repeat([]byte{42}, 32))
	if err != nil {
		t.Fatal(err)
	}
	st, err := sqlite.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	key, err := st.InitializeInstanceSigningKey(t.Context(), box)
	clear(key)
	if err != nil {
		t.Fatal(err)
	}
	var cfg config.Notifications
	cfg.BackupAlerts = true
	cfg.SecurityAlerts = true
	cfg.BackupOverdue = true
	cfg.WebhookURL = "https://example.invalid/hook"
	cfg.Email.Enabled = true
	cfg.Email.Password = "smtp-secret"
	cfg.Email.Address = "mail.invalid:465"
	cfg.Email.Username = "user"
	cfg.Telegram.Enabled = true
	cfg.Telegram.BotToken = "telegram-secret"
	cfg.Telegram.ChatID = "-123"
	body, _ := json.Marshal(cfg)
	sealed, err := box.Seal(body, secret.NotificationSettingsAAD())
	if err != nil {
		t.Fatal(err)
	}
	if err = st.SaveNotificationSettings(t.Context(), 0, sealed, "fixture"); err != nil {
		t.Fatal(err)
	}
	if err = st.Close(); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", sqliteURI(path, "mode=rw&_pragma=foreign_keys(1)&_pragma=busy_timeout(5000)"))
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { db.Close() })
	normalizationSQL(t, db, `
 INSERT INTO credentials(id,name,username,secret_ciphertext,created_at,updated_at) VALUES(1,'router','service',X'010203','old','old');
 INSERT INTO devices(id,name,address,credential_id,created_at,updated_at) VALUES(1,'router','192.0.2.1',1,'old','old');
 INSERT INTO job_definitions(id,name,kind,enabled) VALUES(1,'weekly','binary_backup',1);
 INSERT INTO job_runs(id,definition_id,kind,device_id,state,queued_at,error,output,attempt) VALUES
 (1,1,'external_copy',1,'running','old','original error','original output',3),
 (2,1,'binary_backup',1,'queued','old','','queued output',0),
 (3,1,'config_backup',1,'succeeded','old','','historical output',1);
 INSERT INTO update_campaigns(id,name,target_version,state,created_at) VALUES(1,'active','7.0','rolling','old'),(2,'done','7.0','done','old');
 INSERT INTO update_campaign_devices(campaign_id,device_id,state,error) VALUES(1,1,'installing','original device outcome');
 INSERT INTO change_plans(id,title,script,state,created_at) VALUES(1,'apply','/fixture','applying','old'),(2,'rollback','/fixture','rolling_back','old'),(3,'done','/fixture','done','old');
 INSERT INTO change_plan_devices(plan_id,device_id,state,error) VALUES(1,1,'applying','original plan outcome');
 INSERT INTO users(id,username,password_hash,session_epoch,created_at,updated_at,totp_seed_sealed,totp_confirmed,user_handle) VALUES(1,'operator','password-hash',7,'old','old',X'0102',1,X'0304');
 INSERT INTO webauthn_credentials(user_id,credential_id,public_key,created_at) VALUES(1,X'0506',X'0708','old');
 INSERT INTO api_tokens(name,token_hash,created_at) VALUES('api','token-hash','old');
 INSERT INTO device_locks VALUES(1,'stale','old','future');
 INSERT INTO campaign_locks VALUES(1,'stale','future');
 INSERT INTO security_refresh_lock VALUES(1,'stale','future');
 INSERT INTO security_feed_state(source,lease_token,lease_until,snapshot) VALUES('nvd','stale','future',X'0102');
 INSERT INTO security_deliveries(device_id,destination,delivered_fingerprint,delivered_evidence,lease_token,lease_until) VALUES(1,'email','delivered','{}','stale','future');
 INSERT INTO backup_alerts(id,event_id,device_id,definition_id,run_id,event_type,backup_type,device_name,created_at,last_success,reason,next_attempt_at,lease_owner,lease_until) VALUES(1,'event',1,1,1,'failure','binary','router','old','','original reason','future','stale','future');
 INSERT INTO backup_alert_deliveries(alert_id,destination,next_attempt_at,lease_owner,lease_until) VALUES(1,'email','future','stale','future');
 UPDATE backup_alerts SET delivery_error='original delivery error';
 UPDATE backup_alert_deliveries SET delivery_error='original delivery error';
 INSERT INTO backup_alert_destination_delays VALUES('email','future');
 INSERT INTO s3_destinations(id,name,revision,sealed) VALUES(1,'archive',1,X'0102');
 INSERT INTO s3_monitoring(destination_id,enabled,alerts,next_at,lease_token,lease_until,latest,last_success) VALUES(1,1,1,99,'stale',99,X'0102',X'0304');
 INSERT INTO s3_alerts(destination_id,revision,generation,recipient,category,state,created_at,next_at,lease_owner,lease_until,detail) VALUES(1,1,1,'email','endpoint','failed',1,99,'stale',99,'original incident');
 INSERT INTO external_copies(run_id,device_id,definition_id,destination_id,operation_id,intent,phase,attempts,fence,reservation,capture_receipt,transfer_receipt,remote_started) VALUES(1,1,1,1,'transfer','original intent','transferring',3,'stale',268435456,'original capture receipt','original transfer receipt',1);
 INSERT INTO recovery_operations(id,created_at,updated_at) VALUES('cccccccccccccccccccccccccccccccc','old','old');
 INSERT INTO recovery_files(blob_id,operation_id) VALUES('dddddddddddddddddddddddddddddddd','cccccccccccccccccccccccccccccccc');
 INSERT INTO config_snapshots(device_id,taken_at,canon_sha256,raw_zstd,canon_zstd,reason,changed) VALUES(1,'old','hash',X'0102',X'0304','manual',1);
 INSERT INTO binary_backups(device_id,taken_at,os_version,blob_id,sha256,size_bytes,reason,backup_password_ref) VALUES(1,'old','7.0','blob','hash',123,'manual','retained-password-ref');
 `)
	return db, box, cfg
}

func normalizationSQL(t *testing.T, db *sql.DB, query string, args ...any) {
	t.Helper()
	if _, err := db.Exec(query, args...); err != nil {
		t.Fatal(err)
	}
}
func normalizationScalar(t *testing.T, db *sql.DB, query string) string {
	t.Helper()
	var out string
	if err := db.QueryRow(query).Scan(&out); err != nil {
		t.Fatal(err)
	}
	return out
}
func normalizationDump(t *testing.T, db *sql.DB, table string) string {
	t.Helper()
	rows, err := db.Query("SELECT * FROM " + table + " ORDER BY rowid")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	cols, err := rows.Columns()
	if err != nil {
		t.Fatal(err)
	}
	var all [][]any
	for rows.Next() {
		values := make([]any, len(cols))
		ptrs := make([]any, len(cols))
		for i := range values {
			ptrs[i] = &values[i]
		}
		if err = rows.Scan(ptrs...); err != nil {
			t.Fatal(err)
		}
		all = append(all, values)
	}
	if err = rows.Err(); err != nil {
		t.Fatal(err)
	}
	out, _ := json.Marshal(all)
	return string(out)
}

func TestInstanceNormalizationAtomicStateAndReplay(t *testing.T) {
	db, box, cfg := normalizationFixture(t)
	preserved := map[string]string{}
	for _, name := range []string{"credentials", "devices", "webauthn_credentials", "config_snapshots", "binary_backups", "update_campaign_devices", "change_plan_devices", "recovery_operations", "recovery_files", "recovery_namespace", "instance_signing_key", "s3_destinations"} {
		preserved[name] = normalizationDump(t, db, name)
	}
	originalExternal := normalizationScalar(t, db, `SELECT json_array(intent,phase,attempts,reservation,capture_receipt,transfer_receipt,remote_started,closed) FROM external_copies`)
	report, err := NormalizeInstanceDatabase(t.Context(), db, box, normalizationOperation, normalizationSnapshot)
	if err != nil {
		t.Fatal(err)
	}
	if report.Changes["job_runs"] != 2 || report.Changes["plans"] != 2 || report.Changes["user_sessions"] != 1 {
		t.Fatal(report)
	}
	for name, want := range preserved {
		if got := normalizationDump(t, db, name); got != want {
			t.Fatalf("%s changed", name)
		}
	}
	for query, want := range map[string]string{
		`SELECT group_concat(state) FROM job_runs ORDER BY id`:                                              "cancelled,cancelled,succeeded",
		`SELECT group_concat(state) FROM update_campaigns ORDER BY id`:                                      "paused,done",
		`SELECT group_concat(state) FROM change_plans ORDER BY id`:                                          "failed,failed,done",
		`SELECT session_epoch FROM users`:                                                                   "8",
		`SELECT json_array(password_hash,hex(totp_seed_sealed),totp_confirmed,hex(user_handle)) FROM users`: `["password-hash","0102",1,"0304"]`,
		`SELECT expires_at FROM api_tokens`:                                                                 "1970-01-01T00:00:00Z",
		`SELECT token_hash FROM api_tokens`:                                                                 "token-hash",
		`SELECT enabled FROM job_definitions`:                                                               "0",
		`SELECT held FROM maintenance_hold`:                                                                 "1",
		`SELECT count(*) FROM device_locks`:                                                                 "0",
		`SELECT count(*) FROM campaign_locks`:                                                               "0",
		`SELECT count(*) FROM security_refresh_lock`:                                                        "0",
		`SELECT length(lease_token)+length(lease_until) FROM security_feed_state`:                           "0",
		`SELECT length(lease_token)+length(lease_until) FROM security_deliveries`:                           "0",
		`SELECT hex(snapshot) FROM security_feed_state`:                                                     "0102",
		`SELECT delivered_fingerprint FROM security_deliveries`:                                             "delivered",
		`SELECT delivered_evidence FROM security_deliveries`:                                                "{}",
		`SELECT delivery_state FROM backup_alerts`:                                                          "cancelled",
		`SELECT delivery_state FROM backup_alert_deliveries`:                                                "cancelled",
		`SELECT delivery_state FROM s3_alerts`:                                                              "cancelled",
		`SELECT enabled+alerts+next_at+lease_until FROM s3_monitoring`:                                      "0",
		`SELECT length(lease_token) FROM s3_monitoring`:                                                     "0",
		`SELECT length(fence) FROM external_copies`:                                                         "0",
		`SELECT json_array(intent,phase,attempts,reservation,capture_receipt,transfer_receipt,remote_started,closed) FROM external_copies`: originalExternal,
		`SELECT output FROM job_runs WHERE id=1`: "original output",
	} {
		if got := normalizationScalar(t, db, query); got != want {
			t.Fatalf("%s: %q != %q", query, got, want)
		}
	}
	if !strings.HasPrefix(normalizationScalar(t, db, `SELECT error FROM job_runs WHERE id=1`), "original error\nWhole-service recovery") {
		t.Fatal("original error lost")
	}
	for _, table := range []string{"backup_alerts", "backup_alert_deliveries"} {
		if !strings.HasPrefix(normalizationScalar(t, db, "SELECT delivery_error FROM "+table), "original delivery error\nWhole-service recovery") {
			t.Fatal("original delivery error lost")
		}
	}
	var sealed []byte
	if err = db.QueryRow(`SELECT sealed FROM notification_settings`).Scan(&sealed); err != nil {
		t.Fatal(err)
	}
	body, err := box.Open(sealed, secret.NotificationSettingsAAD())
	if err != nil {
		t.Fatal(err)
	}
	var got config.Notifications
	if err = json.Unmarshal(body, &got); err != nil {
		t.Fatal(err)
	}
	cfg.BackupAlerts = false
	cfg.SecurityAlerts = false
	cfg.BackupOverdue = false
	cfg.Email.Enabled = false
	cfg.Telegram.Enabled = false
	if !reflect.DeepEqual(got, cfg) {
		t.Fatal("notification credentials changed")
	}
	before := normalizationDump(t, db, "audit_log")
	replay, err := NormalizeInstanceDatabase(t.Context(), db, box, normalizationOperation, normalizationSnapshot)
	if err != nil || !reflect.DeepEqual(report, replay) || before != normalizationDump(t, db, "audit_log") {
		t.Fatal("replay changed state", replay, err)
	}
	if normalizationScalar(t, db, `SELECT session_epoch FROM users`) != "8" {
		t.Fatal("epoch incremented twice")
	}
	if _, err = NormalizeInstanceDatabase(t.Context(), db, box, normalizationOperation, strings.Repeat("e", 32)); err == nil {
		t.Fatal("different snapshot reused operation")
	}
	encoded, _ := json.Marshal(report)
	for _, value := range []string{"smtp-secret", "telegram-secret", "password-hash", "192.0.2.1"} {
		if bytes.Contains(encoded, []byte(value)) {
			t.Fatal("report leaked private values")
		}
	}
}

func TestInstanceNormalizationRollback(t *testing.T) {
	for _, failure := range []string{"wrong-key", "schema", "notification", "epoch-overflow", "revision-overflow", "late-failure", "cancelled", "mid-cancellation"} {
		t.Run(failure, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			function := fmt.Sprintf("normalization_cancel_%x", time.Now().UnixNano())
			if failure == "mid-cancellation" {
				if err := modernsqlite.RegisterScalarFunction(function, 0, func(_ *modernsqlite.FunctionContext, _ []driver.Value) (driver.Value, error) {
					cancel()
					return int64(0), nil
				}); err != nil {
					t.Fatal(err)
				}
			}
			db, box, _ := normalizationFixture(t)
			switch failure {
			case "wrong-key":
				box, _ = secret.New(bytes.Repeat([]byte{99}, 32))
			case "schema":
				normalizationSQL(t, db, `DELETE FROM schema_migrations WHERE version=(SELECT max(version) FROM schema_migrations)`)
			case "notification":
				normalizationSQL(t, db, `UPDATE notification_settings SET sealed=X'1234'`)
			case "epoch-overflow":
				normalizationSQL(t, db, `UPDATE users SET session_epoch=9223372036854775807`)
			case "revision-overflow":
				normalizationSQL(t, db, `UPDATE notification_settings SET revision=9223372036854775807`)
			case "late-failure":
				normalizationSQL(t, db, `CREATE TRIGGER normalization_failure BEFORE UPDATE ON users BEGIN SELECT RAISE(ABORT,'private fixture error'); END`)
			case "cancelled":
				cancel()
			case "mid-cancellation":
				normalizationSQL(t, db, "CREATE TRIGGER normalization_cancel BEFORE UPDATE ON users BEGIN SELECT "+function+"(); END")
			}
			before := map[string]string{}
			for _, table := range []string{"notification_settings", "job_definitions", "job_runs", "change_plans", "update_campaigns", "users", "api_tokens", "maintenance_hold", "backup_alerts", "backup_alert_deliveries", "s3_alerts", "s3_monitoring", "external_copies", "device_locks", "campaign_locks", "audit_log"} {
				before[table] = normalizationDump(t, db, table)
			}
			report, err := NormalizeInstanceDatabase(ctx, db, box, normalizationOperation, normalizationSnapshot)
			if err == nil {
				t.Fatal("failure accepted", report)
			}
			if strings.Contains(err.Error(), "private fixture error") {
				t.Fatal("database error leaked")
			}
			if (failure == "cancelled" || failure == "mid-cancellation") && !errors.Is(err, context.Canceled) {
				t.Fatal("lost cancellation", err)
			}
			for table, want := range before {
				if got := normalizationDump(t, db, table); got != want {
					t.Fatalf("partial normalization of %s", table)
				}
			}
		})
	}
}

// A captured outbox can contain a claimed attempt as well as waiting deliveries.
// Neither may become eligible again when the operator later enables alerts.
func TestInstanceNormalizationOutboxStates(t *testing.T) {
	db, box, _ := normalizationFixture(t)
	normalizationSQL(t, db, `
 UPDATE backup_alerts SET routed=1,lease_owner='',lease_until='';
 UPDATE backup_alert_deliveries SET lease_owner='',lease_until='';
 INSERT INTO backup_alert_deliveries(alert_id,destination,delivery_state,attempts,lease_owner,lease_until,delivery_error,next_attempt_at) VALUES
 (1,'telegram','sending',2,'old-worker','future','interrupted attempt',''),
 (1,'webhook','delivered',1,'','','historical result','');
 UPDATE s3_alerts SET lease_owner='',lease_until=0;
 INSERT INTO s3_alerts(destination_id,revision,generation,recipient,category,state,created_at,delivery_state,attempts,lease_owner,lease_until,detail,next_at) VALUES
 (1,1,1,'telegram','endpoint','failed',2,'sending',2,'old-worker',99,'interrupted incident',0),
 (1,1,1,'email','capacity','ok',3,'delivered',1,'',0,'historical incident',0);
 `)
	parent := normalizationDump(t, db, "backup_alerts")
	report, err := NormalizeInstanceDatabase(t.Context(), db, box, normalizationOperation, normalizationSnapshot)
	if err != nil {
		t.Fatal(err)
	}
	if report.Changes["backup_alerts"] != 0 || report.Changes["backup_deliveries"] != 2 || report.Changes["s3_alerts"] != 2 {
		t.Fatal(report)
	}
	if normalizationDump(t, db, "backup_alerts") != parent {
		t.Fatal("routed historical parent changed")
	}
	for query, want := range map[string]string{
		`SELECT delivery_state FROM backup_alert_deliveries WHERE destination='telegram'`:                                                                                    "cancelled",
		`SELECT attempts FROM backup_alert_deliveries WHERE destination='telegram'`:                                                                                          "2",
		`SELECT lease_owner||lease_until FROM backup_alert_deliveries WHERE destination='telegram'`:                                                                          "",
		`SELECT delivery_error FROM backup_alert_deliveries WHERE destination='telegram'`:                                                                                    "interrupted attempt\n" + instanceRecoveryReason,
		`SELECT delivery_state||':'||delivery_error FROM backup_alert_deliveries WHERE destination='webhook'`:                                                                "delivered:historical result",
		`SELECT delivery_state FROM s3_alerts WHERE recipient='telegram'`:                                                                                                    "cancelled",
		`SELECT attempts FROM s3_alerts WHERE recipient='telegram'`:                                                                                                          "2",
		`SELECT length(lease_owner)+lease_until FROM s3_alerts WHERE recipient='telegram'`:                                                                                   "0",
		`SELECT detail FROM s3_alerts WHERE recipient='telegram'`:                                                                                                            "interrupted incident",
		`SELECT delivery_state||':'||detail FROM s3_alerts WHERE category='capacity'`:                                                                                        "delivered:historical incident",
		`SELECT count(*) FROM backup_alert_deliveries WHERE attempts<3 AND (delivery_state='pending' OR (delivery_state='sending' AND lease_until<='2099-01-01T00:00:00Z'))`: "0",
	} {
		if got := normalizationScalar(t, db, query); got != want {
			t.Fatalf("%s: %q != %q", query, got, want)
		}
	}
}
