package recoveryexport

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"github.com/BlackVS/gonetik/internal/snapshot"
)

func TestInstallationValidationRejectsOtherProducerArchitecture(t *testing.T) {
	o, _, _ := preparationFixture(t, nil, func(m *InstanceManifest) {
		m.Producer.Arch = "arm64"
		if runtime.GOARCH == "arm64" {
			m.Producer.Arch = "amd64"
		}
	})
	_, err := prepareInstanceRecovery(t.Context(), o, filepath.Join(filepath.Dir(o.OperationDirectory), "installed"), recoveryStageNoSpaceLimit)
	require(t, err)
	before := hashes(t, o.OperationDirectory)
	_, err = ValidatePreparedInstallation(t.Context(), o, DefaultInstallationValidationLimits())
	if err == nil || !strings.Contains(err.Error(), "platform") {
		t.Fatalf("mismatched architecture accepted: %v", err)
	}
	if !reflect.DeepEqual(before, hashes(t, o.OperationDirectory)) {
		t.Fatal("platform refusal changed evidence")
	}
}

func installationFixture(t *testing.T) InstanceRecoveryStageOptions {
	t.Helper()
	o, _, _ := preparationFixture(t, func(db *sql.DB, payload map[string][]byte) {
		normalizationSQL(t, db, `DELETE FROM external_copies; DELETE FROM s3_alerts; DELETE FROM s3_monitoring; DELETE FROM s3_destinations; DELETE FROM config_snapshots; DELETE FROM binary_backups; DELETE FROM webauthn_credentials; UPDATE users SET totp_seed_sealed=NULL,totp_confirmed=0; UPDATE devices SET credential_id=NULL; DELETE FROM credentials;`)
		delete(payload, "state/blobs/retained.age")
		delete(payload, "state/external-copies/"+strings.Repeat("d", 32)+"/transfer.sqlite")
		hash := sha256.Sum256([]byte(plainData))
		normalizationSQL(t, db, `INSERT INTO config_snapshots(device_id,taken_at,checked_at,canon_sha256,raw_zstd,canon_zstd,reason,changed) VALUES(1,'2026-11-01T00:00:00Z','',?,?,?,'manual',1)`, hex.EncodeToString(hash[:]), snapshot.Compress(plainData), snapshot.Compress(plainData))
	})
	target := filepath.Join(filepath.Dir(o.OperationDirectory), "installed")
	_, err := prepareInstanceRecovery(t.Context(), o, target, recoveryStageNoSpaceLimit)
	require(t, err)
	return o
}

func TestInstallationValidationCancellationPreservesEvidence(t *testing.T) {
	o := installationFixture(t)
	before := hashes(t, o.OperationDirectory)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	got, err := ValidatePreparedInstallation(ctx, o, DefaultInstallationValidationLimits())
	if !errors.Is(err, context.Canceled) || got.Version != 0 {
		t.Fatalf("cancelled validation: %+v %v", got, err)
	}
	if !reflect.DeepEqual(before, hashes(t, o.OperationDirectory)) {
		t.Fatal("cancelled validation changed evidence")
	}
}

func TestInstallationValidationOfflineLifecycle(t *testing.T) {
	o := installationFixture(t)
	original := hashes(t, filepath.Join(o.OperationDirectory, "payloads"))
	working := hashes(t, filepath.Join(o.OperationDirectory, "working"))
	got, err := ValidatePreparedInstallation(t.Context(), o, DefaultInstallationValidationLimits())
	require(t, err)
	if got.Phase != "validated_offline" || got.Secrets.SigningKeys != 1 || got.RecoveryFiles.Reservations != 1 || got.RecoveryFiles.UnverifiedFiles != 0 || got.History.PlainSnapshots != 1 {
		t.Fatalf("report %+v", got)
	}
	again, err := ValidatePreparedInstallation(t.Context(), o, DefaultInstallationValidationLimits())
	require(t, err)
	if !reflect.DeepEqual(got, again) {
		t.Fatal("validation replay differs")
	}
	if !reflect.DeepEqual(original, hashes(t, filepath.Join(o.OperationDirectory, "payloads"))) || !reflect.DeepEqual(working, hashes(t, filepath.Join(o.OperationDirectory, "working"))) {
		t.Fatal("validation changed source or prepared data")
	}
	var saved InstallationValidationReport
	require(t, readCaptureJSON(filepath.Join(o.OperationDirectory, "validation.json"), 1<<20, &saved))
	if !reflect.DeepEqual(saved, got) {
		t.Fatal("durable result differs")
	}
}

func TestInstallationValidationRefusesChangedEvidence(t *testing.T) {
	for _, which := range []string{"archive", "prepared", "inventory", "phase"} {
		t.Run(which, func(t *testing.T) {
			o := installationFixture(t)
			switch which {
			case "archive":
				require(t, os.WriteFile(filepath.Join(o.OperationDirectory, "archive.tar.age"), []byte("changed"), 0600))
			case "prepared":
				require(t, os.WriteFile(filepath.Join(o.OperationDirectory, "working/data/master.key"), []byte(strings.Repeat("a", 32)), 0600))
			case "inventory", "phase":
				var p instancePreparationRecord
				require(t, readCaptureJSON(filepath.Join(o.OperationDirectory, "preparation.json"), 32<<20, &p))
				if which == "inventory" {
					p.Files = nil
				} else {
					p.Phase = "normalizing"
				}
				require(t, writePreparationRecord(o.OperationDirectory, p))
			}
			got, err := ValidatePreparedInstallation(t.Context(), o, DefaultInstallationValidationLimits())
			if err == nil || got.Version != 0 {
				t.Fatal("changed or incomplete state accepted")
			}
			if _, err = os.Stat(filepath.Join(o.OperationDirectory, "validation.json")); !os.IsNotExist(err) {
				t.Fatal("failed validation published report")
			}
		})
	}
}
