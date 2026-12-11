package recoveryexport

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/BlackVS/gonetik/internal/stateaccess"
	passwd "github.com/BlackVS/gonetik/deps/gosec2fa/password"
)

func TestInstallationPublicationAndActivationReplay(t *testing.T) {
	for _, stop := range []string{"complete", "publication-ready", "publication-renamed", "activation-prepared", "activation-database", "activation-releasing", "activation-gate-removed"} {
		t.Run(stop, func(t *testing.T) {
			o := installationFixture(t)
			original := hashes(t, filepath.Join(o.OperationDirectory, "payloads"))
			working := hashes(t, filepath.Join(o.OperationDirectory, "working"))
			limits := DefaultInstallationValidationLimits()
			interrupted := errors.New("simulated interruption")
			hook := func(name string) error {
				if name == stop {
					return interrupted
				}
				return nil
			}
			_, err := publishInstanceRecovery(t.Context(), o, limits, hook)
			if stop == "publication-ready" || stop == "publication-renamed" {
				if !errors.Is(err, interrupted) {
					t.Fatalf("publication interruption: %v", err)
				}
			} else {
				require(t, err)
			}
			published, err := PublishInstanceRecovery(t.Context(), o, limits)
			require(t, err)
			if published.Phase != "published" || !published.AutomaticWorkHeld {
				t.Fatalf("publication: %+v", published)
			}
			target := published.Target
			if owner, e := stateaccess.Open(t.Context(), filepath.Join(target, "data"), false); e == nil {
				owner.Close()
				t.Fatal("published data admitted normal access")
			}
			options := InstanceActivationOptions{BootstrapUser: "recovered-admin", BootstrapPassword: []byte("test-recovery-password")}
			_, err = activateInstanceRecovery(t.Context(), o, limits, options, hook)
			if len(stop) > 10 && stop[:10] == "activation" {
				if !errors.Is(err, interrupted) {
					t.Fatalf("activation interruption: %v", err)
				}
			} else {
				require(t, err)
			}
			got, err := ActivateInstanceRecovery(t.Context(), o, limits, InstanceActivationOptions{})
			require(t, err)
			if got.Phase != "activated" || !got.AutomaticWorkHeld {
				t.Fatalf("activation: %+v", got)
			}
			owner, err := stateaccess.Open(t.Context(), filepath.Join(target, "data"), false)
			require(t, err)
			owner.Close()
			if _, err = os.Stat(filepath.Join(target, stateaccess.RecoveryMarker)); err != nil {
				t.Fatal("installation root lost its protective marker")
			}
			db, err := sql.Open("sqlite", sqliteURI(filepath.Join(target, "data/gonetik.db"), "mode=rw"))
			require(t, err)
			var hash string
			require(t, db.QueryRow(`SELECT password_hash FROM users WHERE username='recovered-admin' AND role='admin' AND disabled=0`).Scan(&hash))
			ok, _, err := passwd.Verify(hash, "test-recovery-password")
			require(t, err)
			if !ok {
				t.Fatal("bootstrap password does not authenticate")
			}
			var count int
			require(t, db.QueryRow(`SELECT count(*) FROM audit_log WHERE action='instance.recovery_activate'`).Scan(&count))
			if count != 1 {
				t.Fatalf("activation audit count %d", count)
			}
			require(t, db.QueryRow(`SELECT held FROM maintenance_hold WHERE id=1`).Scan(&count))
			if count != 1 {
				t.Fatal("activation released maintenance")
			}
			require(t, db.QueryRow(`SELECT (SELECT count(*) FROM job_definitions WHERE enabled!=0)+(SELECT count(*) FROM s3_monitoring WHERE enabled!=0 OR alerts!=0)+(SELECT count(*) FROM job_runs WHERE state IN ('queued','running'))`).Scan(&count))
			if count != 0 {
				t.Fatal("activation enabled automatic work")
			}
			// Simulate ordinary post-activation account management. A replay must not reset it.
			_, err = db.Exec(`UPDATE users SET disabled=1 WHERE username='recovered-admin'`)
			require(t, err)
			require(t, db.Close())
			before := hashes(t, filepath.Join(target, "data"))
			_, err = ActivateInstanceRecovery(t.Context(), o, limits, options)
			require(t, err)
			if !reflect.DeepEqual(before, hashes(t, filepath.Join(target, "data"))) {
				t.Fatal("activation replay changed live data")
			}
			if !reflect.DeepEqual(original, hashes(t, filepath.Join(o.OperationDirectory, "payloads"))) || !reflect.DeepEqual(working, hashes(t, filepath.Join(o.OperationDirectory, "working"))) {
				t.Fatal("installation changed retained evidence")
			}
		})
	}
}

func TestInstallationActivationRefusalsPreserveTarget(t *testing.T) {
	for _, which := range []string{"tampered", "short-password", "existing-account", "cancelled", "premature-gate-removal"} {
		t.Run(which, func(t *testing.T) {
			o := installationFixture(t)
			limits := DefaultInstallationValidationLimits()
			p, err := PublishInstanceRecovery(t.Context(), o, limits)
			require(t, err)
			options := InstanceActivationOptions{BootstrapUser: "new-admin", BootstrapPassword: []byte("synthetic-password")}
			ctx := t.Context()
			switch which {
			case "tampered":
				require(t, os.WriteFile(filepath.Join(p.Target, "data/master.key"), []byte("changed"), 0600))
			case "short-password":
				options.BootstrapPassword = []byte("short")
			case "existing-account":
				db, e := sql.Open("sqlite", coldURI(filepath.Join(p.Target, "data/gonetik.db")))
				require(t, e)
				require(t, db.QueryRow(`SELECT username FROM users LIMIT 1`).Scan(&options.BootstrapUser))
				require(t, db.Close())
			case "cancelled":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			case "premature-gate-removal":
				stop := errors.New("stop")
				_, e := activateInstanceRecovery(ctx, o, limits, options, func(name string) error {
					if name == "activation-prepared" {
						return stop
					}
					return nil
				})
				if !errors.Is(e, stop) {
					t.Fatal(e)
				}
				require(t, os.Remove(filepath.Join(p.Target, "data", stateaccess.RecoveryMarker)))
			}
			before := hashes(t, p.Target)
			got, err := ActivateInstanceRecovery(ctx, o, limits, options)
			if err == nil || got.Phase != "" {
				t.Fatalf("unsafe activation accepted: %+v %v", got, err)
			}
			if !reflect.DeepEqual(before, hashes(t, p.Target)) {
				t.Fatal("refused activation changed target")
			}
		})
	}
}

func TestInstallationRefusesExistingTargetAndPreparedCleanup(t *testing.T) {
	o := installationFixture(t)
	target := filepath.Join(filepath.Dir(o.OperationDirectory), "installed")
	require(t, os.Mkdir(target, 0700))
	require(t, os.WriteFile(filepath.Join(target, "operator-file"), []byte("preserve"), 0600))
	before := hashes(t, target)
	if _, err := PublishInstanceRecovery(t.Context(), o, DefaultInstallationValidationLimits()); err == nil {
		t.Fatal("existing target accepted")
	}
	if !reflect.DeepEqual(before, hashes(t, target)) {
		t.Fatal("existing target changed")
	}
	staging := hashes(t, o.OperationDirectory)
	if err := DiscardInstanceRecoveryStaging(t.Context(), o.OperationDirectory); err == nil {
		t.Fatal("prepared plaintext cleanup falsely accepted")
	}
	if !reflect.DeepEqual(staging, hashes(t, o.OperationDirectory)) {
		t.Fatal("refused cleanup changed staging")
	}
}
