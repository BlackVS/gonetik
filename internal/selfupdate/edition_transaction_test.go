package selfupdate

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type conversionHost struct {
	transactionHost
	converted bool
}

func (h *conversionHost) TransitionState(_ context.Context, c Candidate) error {
	if h.active || !h.locked {
		return errors.New("conversion without exclusive stopped state")
	}
	op, err := ReadOperation(filepath.Join(h.dir, "upgrade"))
	if err != nil {
		return err
	}
	if op.Phase != "converting" || !op.StateMutation {
		return errors.New("conversion intent was not durable")
	}
	backup, err := os.ReadFile(filepath.Join(op.BackupDir, "old-binary"))
	if err != nil || string(backup) != "old" {
		return errors.New("missing verified rollback")
	}
	h.converted = true
	if h.fail == "convert" {
		return errors.New("conversion interrupted after state commit")
	}
	return nil
}

func TestEditionConversionTransactionBoundaries(t *testing.T) {
	for _, failure := range []string{"", "backup", "convert", "replace", "start", "health"} {
		t.Run(failure, func(t *testing.T) {
			dir := t.TempDir()
			host := &conversionHost{transactionHost: transactionHost{dir: dir, active: true, fail: failure}}
			if err := os.WriteFile(filepath.Join(dir, "installed"), []byte("old"), 0600); err != nil {
				t.Fatal(err)
			}
			c := Candidate{Release: Manifest{Version: "v0.9.0"}, Transition: &Transition{From: "pro", To: "home", Digest: strings.Repeat("a", 64)}}
			for i := 0; i < 1000; i++ {
				c.Transition.SuspendedSchedules = append(c.Transition.SuspendedSchedules, strings.Repeat("schedule", 20))
			}
			op, err := Apply(context.Background(), filepath.Join(dir, "upgrade"), c, host)
			if (err != nil) != (failure != "") {
				t.Fatalf("unexpected result: %v", err)
			}
			stored, readErr := ReadOperation(filepath.Join(dir, "upgrade"))
			if readErr != nil || stored.Phase != op.Phase {
				t.Fatalf("journal unreadable: %v", readErr)
			}
			if len(c.Transition.SuspendedSchedules) != 1000 {
				t.Fatal("journal altered the operator preview")
			}
			if failure == "backup" {
				if host.converted || !host.active {
					t.Fatal("backup failure changed state or prevented safe restart")
				}
			} else {
				if !host.converted || !stored.StateMutation {
					t.Fatal("missing conversion")
				}
				if failure != "" && (host.active || op.Phase != "recovery_required") {
					t.Fatal("uncertain converted state was restarted")
				}
			}
			if host.locked {
				t.Fatal("state lock leaked")
			}
		})
	}
}

func TestEditionConversionRecoveryBoundaries(t *testing.T) {
	candidate := func(contents, version string) Candidate {
		return Candidate{Release: Manifest{Version: version}, Artifact: Artifact{SHA256: fmt.Sprintf("%x", sha256.Sum256([]byte(contents))), Bytes: int64(len(contents))}}
	}
	for _, phase := range []string{"converting", "replacing", "starting", "verifying", "recovery_required"} {
		for _, installed := range []string{"old", "new", "unexpected"} {
			t.Run(phase+"/"+installed, func(t *testing.T) {
				dir := t.TempDir()
				host := &transactionHost{dir: dir}
				op := Operation{ID: "fixture", Phase: phase, StateMutation: true, Previous: candidate("old", "v0.8.1"), Candidate: candidate("new", "v0.9.0")}
				if err := os.WriteFile(filepath.Join(dir, "installed"), []byte(installed), 0600); err != nil {
					t.Fatal(err)
				}
				if err := saveOperation(dir, op); err != nil {
					t.Fatal(err)
				}
				result, err := Recover(context.Background(), dir, host)
				allowed := phase != "converting" && installed == "new"
				if (err == nil) != allowed {
					t.Fatalf("allowed=%v: %v", allowed, err)
				}
				if allowed && (!host.active || result.Phase != "completed") {
					t.Fatal("authorized candidate was not verified")
				}
				if !allowed && host.active {
					t.Fatal("started a binary over uncertain converted state")
				}
			})
		}
	}
}
