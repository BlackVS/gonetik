package recoveryexport

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/BlackVS/gonetik/internal/config"
	"github.com/BlackVS/gonetik/internal/secret"
	"github.com/BlackVS/gonetik/internal/stateaccess"
)

func preparationFixture(t *testing.T, mutate func(*sql.DB, map[string][]byte), manifestChanges ...func(*InstanceManifest)) (InstanceRecoveryStageOptions, InstanceManifest, map[string][]byte) {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("Linux recovery profile")
	}
	db, box, _ := normalizationFixture(t)
	var seq int
	var name, dbPath string
	require(t, db.QueryRow("PRAGMA database_list").Scan(&seq, &name, &dbPath))
	var sealed []byte
	require(t, db.QueryRow("SELECT sealed_seed FROM instance_signing_key WHERE id=1").Scan(&sealed))
	seed, err := box.Open(sealed, secret.InstanceSigningKeyAAD())
	require(t, err)
	signer := ed25519.NewKeyFromSeed(seed)
	clear(seed)
	m, payload, _, identity := instanceFixture(t)
	var cfg config.Config
	cfg.DataDir = "/var/lib/gonetik"
	cfg.Notify.WebhookURL = "https://example.invalid/secret"
	cfg.Notify.Email.Enabled = true
	cfg.Notify.Email.Password = "private-password"
	payload["deployment/config.json"], err = config.CaptureJSON(cfg)
	require(t, err)
	payload["state/master-key"] = bytes.Repeat([]byte{42}, 32)
	payload["state/blobs/retained.age"] = []byte("retained ciphertext")
	id := strings.Repeat("d", 32)
	receipt := `{"output":"/var/lib/gonetik-external-copies/` + id + `/archive.tar.age","ciphertext_bytes":123,"unknown":"keep me"}`
	_, err = db.Exec("UPDATE external_copies SET operation_id=?,capture_receipt=?", id, receipt)
	require(t, err)
	m.Roots = append(m.Roots, InstanceRoot{"state/external-copies", "/var/lib/gonetik-external-copies"})
	payload["state/external-copies/"+id+"/transfer.sqlite"] = []byte("retained transfer journal")
	if mutate != nil {
		mutate(db, payload)
	}
	require(t, db.QueryRow("SELECT max(version) FROM schema_migrations").Scan(&m.SchemaVersion))
	require(t, db.Close())
	payload["state/database"], err = os.ReadFile(dbPath)
	require(t, err)
	for _, change := range manifestChanges {
		change(&m)
	}
	instanceFixtureFiles(&m, payload)
	raw, err := json.Marshal(m)
	require(t, err)
	cipher := encryptValidation(t, instancePlain(t, raw, m.Files, payload, signer), identity)
	dir := t.TempDir()
	require(t, os.Chmod(dir, 0700))
	archive := filepath.Join(dir, "source.age")
	require(t, os.WriteFile(archive, cipher, 0600))
	limits := DefaultInstanceValidationLimits()
	limits.PayloadBytes = 16 << 20
	limits.CiphertextBytes = 16 << 20
	o := InstanceRecoveryStageOptions{OperationDirectory: filepath.Join(dir, "operation"), Archive: archive, Identity: identity, Signer: signer.Public().(ed25519.PublicKey), Limits: limits}
	_, err = stageInstanceRecovery(t.Context(), o, recoveryStageNoSpaceLimit)
	require(t, err)
	require(t, os.Remove(archive))
	o.Archive = ""
	return o, m, payload
}

func TestInstancePreparationLifecycle(t *testing.T) {
	o, m, payload := preparationFixture(t, nil)
	target := filepath.Join(filepath.Dir(o.OperationDirectory), "final")
	t.Setenv("GONETIK_DATA_DIR", "/wrong/host/path")
	first, err := prepareInstanceRecovery(t.Context(), o, target, recoveryStageNoSpaceLimit)
	require(t, err)
	if first.Phase != "prepared" || first.SnapshotID != m.SnapshotID || first.Target != target {
		t.Fatal(first)
	}
	if _, err = os.Stat(target); !os.IsNotExist(err) {
		t.Fatal("target was touched")
	}
	second, err := prepareInstanceRecovery(t.Context(), o, target, recoveryStageNoSpaceLimit)
	require(t, err)
	if !reflect.DeepEqual(first, second) {
		t.Fatal("replay differs")
	}
	for name, want := range payload {
		got, e := os.ReadFile(filepath.Join(o.OperationDirectory, "payloads", name))
		require(t, e)
		if !bytes.Equal(got, want) {
			t.Fatal("original changed", name)
		}
	}
	raw, err := os.ReadFile(filepath.Join(first.WorkingDirectory, "deployment/config.json"))
	require(t, err)
	cfg, err := decodeRecoveryConfiguration(raw)
	require(t, err)
	if cfg.DataDir != target+"/data" || cfg.Notify.Email.Enabled || cfg.Notify.WebhookURL != "" || cfg.Notify.Email.Password != "private-password" {
		t.Fatal("configuration rebase failed")
	}
	for _, root := range []string{first.WorkingDirectory, filepath.Join(first.WorkingDirectory, "data")} {
		if _, err = stateaccess.Open(t.Context(), root, true); !errors.Is(err, stateaccess.ErrRecoveryPending) {
			t.Fatal("missing gate", err)
		}
	}
	db, err := sql.Open("sqlite", coldURI(filepath.Join(first.WorkingDirectory, "data/gonetik.db")))
	require(t, err)
	defer db.Close()
	var epoch, held, enabled int
	require(t, db.QueryRow("SELECT session_epoch FROM users WHERE id=1").Scan(&epoch))
	require(t, db.QueryRow("SELECT held FROM maintenance_hold WHERE id=1").Scan(&held))
	require(t, db.QueryRow("SELECT enabled FROM job_definitions WHERE id=1").Scan(&enabled))
	if epoch != 8 || held != 1 || enabled != 0 {
		t.Fatal(epoch, held, enabled)
	}
	var receipt, transfer string
	var reservation int64
	require(t, db.QueryRow("SELECT capture_receipt,transfer_receipt,reservation FROM external_copies WHERE run_id=1").Scan(&receipt, &transfer, &reservation))
	if !strings.Contains(receipt, target+"/data-external-copies/") || !strings.Contains(receipt, "keep me") || transfer != "original transfer receipt" || reservation != 268435456 {
		t.Fatal("custody changed")
	}
	if _, err = prepareInstanceRecovery(t.Context(), o, target+"-other", recoveryStageNoSpaceLimit); err == nil {
		t.Fatal("target rebound")
	}
	require(t, os.WriteFile(filepath.Join(first.WorkingDirectory, "data/blobs/retained.age"), []byte("changed"), 0600))
	if _, err = prepareInstanceRecovery(t.Context(), o, target, recoveryStageNoSpaceLimit); err == nil {
		t.Fatal("changed completed tree accepted")
	}
}

func TestInstancePreparationRejectsBeforeDatabaseUse(t *testing.T) {
	for _, which := range []string{"source", "ciphertext", "config", "schema", "key", "receipt", "link"} {
		t.Run(which, func(t *testing.T) {
			o, _, _ := preparationFixture(t, func(db *sql.DB, payload map[string][]byte) {
				switch which {
				case "config":
					payload["deployment/config.json"] = []byte(`{"data_dir":"/var/lib/gonetik","unknown":true}`)
				case "schema":
					_, err := db.Exec("DELETE FROM schema_migrations WHERE version='0042_maintenance_hold'")
					require(t, err)
				case "key":
					payload["state/master-key"] = bytes.Repeat([]byte{99}, 32)
				case "receipt":
					_, err := db.Exec("UPDATE external_copies SET capture_receipt='{}'")
					require(t, err)
				}
			})
			switch which {
			case "source":
				require(t, os.WriteFile(filepath.Join(o.OperationDirectory, "payloads/state/database"), []byte("changed"), 0600))
			case "ciphertext":
				require(t, os.WriteFile(filepath.Join(o.OperationDirectory, "archive.tar.age"), []byte("changed"), 0600))
			case "link":
				require(t, os.Symlink(t.TempDir(), filepath.Join(o.OperationDirectory, "working")))
			}
			target := filepath.Join(filepath.Dir(o.OperationDirectory), "final")
			if _, err := prepareInstanceRecovery(t.Context(), o, target, recoveryStageNoSpaceLimit); err == nil {
				t.Fatal("invalid preparation accepted")
			}
			if which == "source" || which == "ciphertext" || which == "config" {
				if _, err := os.Stat(filepath.Join(o.OperationDirectory, "preparation.json")); !os.IsNotExist(err) {
					t.Fatal("derivation began before validation")
				}
			}
		})
	}
}

func TestInstancePreparationInterruptedReplay(t *testing.T) {
	for _, phase := range []string{"copying", "normalizing"} {
		t.Run(phase, func(t *testing.T) {
			o, m, _ := preparationFixture(t, nil)
			target := filepath.Join(filepath.Dir(o.OperationDirectory), "final")
			if phase == "copying" {
				_, err := prepareInstanceRecovery(t.Context(), o, target, func(string, int64) error { return errors.New("no space") })
				if err == nil {
					t.Fatal("space error ignored")
				}
				require(t, os.WriteFile(filepath.Join(o.OperationDirectory, "preparation-file.next"), []byte("torn private copy"), 0600))
			} else {
				_, err := prepareInstanceRecovery(t.Context(), o, target, recoveryStageNoSpaceLimit)
				require(t, err)
				var r instancePreparationRecord
				require(t, readCaptureJSON(filepath.Join(o.OperationDirectory, "preparation.json"), 32<<20, &r))
				r.Phase = "normalizing"
				r.Files = []InstanceFile{}
				require(t, writePreparationRecord(o.OperationDirectory, r))
				require(t, os.WriteFile(filepath.Join(o.OperationDirectory, "preparation-record.next"), []byte("torn report"), 0600))
			}
			result, err := prepareInstanceRecovery(t.Context(), o, target, recoveryStageNoSpaceLimit)
			require(t, err)
			if result.Normalization.Changes["user_sessions"] != 1 {
				t.Fatal(result)
			}
			require(t, verifyRecoveryStage(t.Context(), o.OperationDirectory, m))
			again, err := prepareInstanceRecovery(t.Context(), o, target, recoveryStageNoSpaceLimit)
			require(t, err)
			if !reflect.DeepEqual(result, again) {
				t.Fatal("unstable replay")
			}
		})
	}
}

func TestInstancePreparationCancellation(t *testing.T) {
	o, _, _ := preparationFixture(t, nil)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := prepareInstanceRecovery(ctx, o, "/replacement", recoveryStageNoSpaceLimit); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(o.OperationDirectory, "working")); !os.IsNotExist(err) {
		t.Fatal("cancelled operation wrote")
	}
}

func TestInstancePreparationOwnershipAndInterruptedCopy(t *testing.T) {
	o, _, _ := preparationFixture(t, nil)
	target := filepath.Join(filepath.Dir(o.OperationDirectory), "final")
	owner, err := stateaccess.Open(t.Context(), o.OperationDirectory, true)
	require(t, err)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Millisecond)
	_, err = prepareInstanceRecovery(ctx, o, target, recoveryStageNoSpaceLimit)
	cancel()
	if err == nil {
		t.Fatal("concurrent preparation bypassed ownership")
	}
	require(t, owner.Close())
	ctx, cancel = context.WithCancel(t.Context())
	_, err = prepareInstanceRecovery(ctx, o, target, func(string, int64) error { cancel(); return nil })
	if !errors.Is(err, context.Canceled) {
		t.Fatal("mid-copy cancellation ignored", err)
	}
	_, err = prepareInstanceRecovery(t.Context(), o, target, recoveryStageNoSpaceLimit)
	require(t, err)
}

func TestInstancePreparationOlderSchemaStaysVerifiedButRefusesPreparation(t *testing.T) {
	// Model the immediately preceding shipped compatibility schema. A newer
	// verifier can stage it, but must not silently migrate the recovery copy.
	o, manifest, payload := preparationFixture(t, func(db *sql.DB, _ map[string][]byte) {
		_, err := db.Exec("DROP TABLE notification_channel_state; DELETE FROM schema_migrations WHERE version='0057_notification_suspension'")
		require(t, err)
	})
	if manifest.SchemaVersion == "0057_notification_suspension" {
		t.Fatal("fixture is not an older schema")
	}
	require(t, verifyRecoveryStage(t.Context(), o.OperationDirectory, manifest))
	target := filepath.Join(filepath.Dir(o.OperationDirectory), "older-schema-target")
	if _, err := prepareInstanceRecovery(t.Context(), o, target, recoveryStageNoSpaceLimit); err == nil || !strings.Contains(err.Error(), "unsupported recovery schema") {
		t.Fatal("newer Community preparation bypassed exact-schema refusal", err)
	}
	actual, err := os.ReadFile(filepath.Join(o.OperationDirectory, "payloads/state/database"))
	require(t, err)
	if !bytes.Equal(actual, payload["state/database"]) {
		t.Fatal("refusal changed the verified database")
	}
	// A gated derived copy may remain for a compatible preparer. It must not
	// be normalized or described as prepared by this newer binary.
	db, err := sql.Open("sqlite", coldURI(filepath.Join(o.OperationDirectory, "working/data/gonetik.db")))
	require(t, err)
	defer db.Close()
	var latest string
	require(t, db.QueryRow("SELECT max(version) FROM schema_migrations").Scan(&latest))
	var normalized, newTable int
	require(t, db.QueryRow("SELECT count(*) FROM audit_log WHERE action='instance.recovery_normalized'").Scan(&normalized))
	require(t, db.QueryRow("SELECT count(*) FROM sqlite_master WHERE name='notification_channel_state'").Scan(&newTable))
	if latest != manifest.SchemaVersion || normalized != 0 || newTable != 0 {
		t.Fatal("refusal migrated or normalized older state", latest, normalized, newTable)
	}
	var record instancePreparationRecord
	require(t, readCaptureJSON(filepath.Join(o.OperationDirectory, "preparation.json"), 32<<20, &record))
	if record.Phase == "prepared" {
		t.Fatal("schema refusal reported prepared")
	}
	if _, err = os.Stat(target); !os.IsNotExist(err) {
		t.Fatal("refusal published a target", err)
	}
}
