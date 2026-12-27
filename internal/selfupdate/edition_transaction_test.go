package selfupdate

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type conversionHost struct {
	transactionHost
	converted bool
	refuse    bool
}

func (h *conversionHost) TransitionState(_ context.Context, c Candidate) (bool, error) {
	if h.active || !h.locked {
		return false, errors.New("conversion without exclusive stopped state")
	}
	op, err := ReadOperation(filepath.Join(h.dir, "upgrade"))
	if err != nil {
		return false, err
	}
	if op.Phase != "converting" || !op.StateMutation {
		return false, errors.New("conversion intent was not durable")
	}
	backup, err := os.ReadFile(filepath.Join(op.BackupDir, "old-binary"))
	if err != nil || string(backup) != "old" {
		return false, errors.New("missing verified rollback")
	}
	if h.fail == "uncertain" {
		return false, errors.New("preview changed")
	}
	if h.refuse {
		return true, errors.New("preview changed")
	}
	h.converted = true
	if h.fail == "convert" {
		return false, errors.New("conversion interrupted after state commit")
	}
	return false, nil
}

func TestEditionConversionTransactionBoundaries(t *testing.T) {
	for _, failure := range []string{"", "backup", "uncertain", "convert", "before-rename", "replace", "start", "health"} {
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
				if host.converted != (failure != "uncertain") || !stored.StateMutation {
					t.Fatal("missing conversion")
				}
				if failure != "" && (host.active || op.Phase != "recovery_required" || stored.RecoveryPrevious) {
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

type failedRelease struct{ io.Closer }

func (f failedRelease) Close() error {
	return errors.Join(f.Closer.Close(), errors.New("unlock failed"))
}

func (h *conversionHost) LockState(ctx context.Context) (io.Closer, error) {
	guard, err := h.transactionHost.LockState(ctx)
	if h.fail == "unlock" {
		return failedRelease{guard}, err
	}
	return guard, err
}

func TestRefusedConversionRecovery(t *testing.T) {
	for _, failure := range []string{"", "start", "health", "unlock"} {
		t.Run("restart-"+failure, func(t *testing.T) {
			ctx := context.Background()
			root := t.TempDir()
			dir := filepath.Join(root, "upgrade")
			h := &conversionHost{transactionHost: transactionHost{dir: root, active: true, fail: failure}, refuse: true}
			installed := filepath.Join(root, "installed")
			if err := os.WriteFile(installed, []byte("old"), 0600); err != nil {
				t.Fatal(err)
			}
			c := Candidate{Release: Manifest{Version: "v0.9.0"}, Transition: &Transition{From: "pro", To: "home", Digest: strings.Repeat("a", 64)}}
			op, err := Apply(ctx, dir, c, h)
			if err == nil || h.converted || h.locked || h.active != (failure == "") {
				t.Fatalf("refusal: %+v %v", op, err)
			}
			for _, file := range []string{installed, filepath.Join(op.BackupDir, "old-binary")} {
				if b, err := os.ReadFile(file); err != nil || string(b) != "old" {
					t.Fatal("lost original", err)
				}
			}
			stored, err := ReadOperation(dir)
			if err != nil || stored.StateMutation || stored.Finished.IsZero() || stored.Error == "" {
				t.Fatal("invalid refusal journal", stored, err)
			}
			if failure != "" {
				if stored.Phase != "recovery_required" || !stored.RecoveryPrevious {
					t.Fatal(stored)
				}
				h.fail = ""
				stored, err = Recover(ctx, dir, h)
				if err != nil || !h.active {
					t.Fatal("previous identity recovery", err)
				}
			}
			if stored.Phase != "failed_before_replace" {
				t.Fatal(stored)
			}
			h.refuse = false
			c.Transition.Digest = strings.Repeat("b", 64)
			next, err := Apply(ctx, dir, c, h)
			if err != nil || !h.converted || next.Phase != "completed" || next.ID == op.ID {
				t.Fatal("fresh preview blocked", next, err)
			}
		})
	}
}
