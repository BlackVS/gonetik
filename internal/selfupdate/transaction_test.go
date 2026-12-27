package selfupdate

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"testing"
)

// This host uses real files for old/new state and backup evidence while replacing
// only the systemd boundary. The Linux adapter is separately qualified in Testlab.
type transactionHost struct {
	dir, fail      string
	active, locked bool
}

func (h *transactionHost) Current(context.Context) (Candidate, error) {
	data, err := os.ReadFile(filepath.Join(h.dir, "installed"))
	v := "v0.8.1"
	if string(data) == "new" {
		v = "v0.9.0"
	}
	return Candidate{Release: Manifest{Version: v}, Artifact: Artifact{SHA256: fmt.Sprintf("%x", sha256.Sum256(data)), Bytes: int64(len(data))}}, err
}

func (h *transactionHost) Preflight(context.Context, Candidate) error {
	if h.fail == "preflight" {
		return errors.New("preflight refused")
	}
	return nil
}
func (h *transactionHost) Stop(context.Context) error { h.active = false; return nil }

type stateCloser struct{ h *transactionHost }

func (c stateCloser) Close() error { c.h.locked = false; return nil }
func (h *transactionHost) LockState(context.Context) (io.Closer, error) {
	h.locked = true
	return stateCloser{h}, nil
}
func (h *transactionHost) Backup(_ context.Context, dir string) error {
	if h.active || !h.locked {
		return errors.New("capture without stopped exclusive state")
	}
	if h.fail == "backup" {
		return errors.New("backup failed")
	}
	data, err := os.ReadFile(filepath.Join(h.dir, "installed"))
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "old-binary"), data, 0600)
}
func (h *transactionHost) Replace(context.Context, Candidate) (bool, error) {
	if h.active || !h.locked {
		return false, errors.New("replacement without stopped exclusive state")
	}
	if h.fail == "before-rename" {
		return true, errors.New("staging failed")
	}
	if err := os.WriteFile(filepath.Join(h.dir, "installed"), []byte("new"), 0600); err != nil {
		return false, err
	}
	if h.fail == "replace" {
		return false, errors.New("uncertain replacement")
	}
	return false, nil
}
func (h *transactionHost) Start(context.Context) error {
	if h.locked {
		return errors.New("restarted with exclusive state held")
	}
	if h.fail == "start" {
		return errors.New("start failed")
	}
	h.active = true
	return nil
}
func (h *transactionHost) Health(context.Context, Candidate) error {
	if h.fail == "health" {
		return errors.New("health failed")
	}
	if !h.active {
		return errors.New("not active")
	}
	return nil
}

func TestUpgradeTransactionFailures(t *testing.T) {
	for _, failure := range []string{"", "preflight", "backup", "replace", "start", "health"} {
		t.Run(failure, func(t *testing.T) {
			dir := t.TempDir()
			host := &transactionHost{dir: dir, fail: failure, active: true}
			if err := os.WriteFile(filepath.Join(dir, "installed"), []byte("old"), 0600); err != nil {
				t.Fatal(err)
			}
			stateDir := filepath.Join(dir, "upgrade")
			op, err := Apply(context.Background(), stateDir, Candidate{Release: Manifest{Version: "v0.9.0"}}, host)
			if (err != nil) != (failure != "") {
				t.Fatalf("wrong outcome: %v", err)
			}
			if host.locked {
				t.Fatal("leaked state lock")
			}
			got, readErr := os.ReadFile(filepath.Join(dir, "installed"))
			if readErr != nil {
				t.Fatal(readErr)
			}
			if failure == "preflight" || failure == "backup" {
				if string(got) != "old" || !host.active {
					t.Fatal("pre-replacement failure did not preserve the running installation")
				}
			} else {
				backup, readErr := os.ReadFile(filepath.Join(op.BackupDir, "old-binary"))
				if readErr != nil || string(backup) != "old" {
					t.Fatal("missing old-state backup")
				}
				if failure != "" && (op.Phase != "recovery_required" || host.active || string(got) != "new") {
					t.Fatal("post-replacement failure silently rolled back or left service running")
				}
			}
			if failure == "" && (op.Phase != "completed" || !host.active) {
				t.Fatal("success not verified")
			}
			if failure != "preflight" {
				stored, readErr := ReadOperation(stateDir)
				if readErr != nil || stored.Phase != op.Phase {
					t.Fatalf("missing durable result: %v", readErr)
				}
			}
		})
	}
}

func TestRecoverFailedReplacement(t *testing.T) {
	for _, failure := range []string{"before-rename", "replace"} {
		t.Run(failure, func(t *testing.T) {
			ctx := context.Background()
			dir := t.TempDir()
			h := &transactionHost{dir: dir, active: true, fail: failure}
			if err := os.WriteFile(filepath.Join(dir, "installed"), []byte("old"), 0600); err != nil {
				t.Fatal(err)
			}
			candidate := Candidate{Release: Manifest{Version: "v0.9.0"}, Artifact: Artifact{
				SHA256: fmt.Sprintf("%x", sha256.Sum256([]byte("new"))), Bytes: 3,
			}}
			state := filepath.Join(dir, "upgrade")
			op, err := Apply(ctx, state, candidate, h)
			if err == nil || h.active || h.locked || op.Phase != "recovery_required" {
				t.Fatalf("expected stopped service pending recovery, got %s, %v", op.Phase, err)
			}
			want := "completed"
			if failure == "before-rename" {
				want = "failed_before_replace"
				h.fail = "health"
				if _, err := Recover(ctx, state, h); err == nil || h.active || h.locked {
					t.Fatal("failed recovery left the service active or locked")
				}
				h.fail = ""
			}
			got, err := Recover(ctx, state, h)
			if err != nil || got.Phase != want || !h.active || h.locked {
				t.Fatalf("want %s, got %s, %v", want, got.Phase, err)
			}
			stored, err := ReadOperation(state)
			if err != nil || stored.ID != op.ID || stored.BackupDir != op.BackupDir || stored.Phase != want {
				t.Fatalf("recovery journal mismatch: %v", err)
			}
			if b, err := os.ReadFile(filepath.Join(op.BackupDir, "old-binary")); err != nil || string(b) != "old" {
				t.Fatal("missing rollback evidence")
			}
		})
	}
}

func TestPreviousRecoveryRequiresRecordedIdentity(t *testing.T) {
	for _, mismatch := range []string{"version", "size", "hash", "missing-hash", "converted", "unmarked"} {
		t.Run(mismatch, func(t *testing.T) {
			ctx := context.Background()
			dir := t.TempDir()
			h := &transactionHost{dir: dir}
			if err := os.WriteFile(filepath.Join(dir, "installed"), []byte("old"), 0600); err != nil {
				t.Fatal(err)
			}
			previous, err := h.Current(ctx)
			if err != nil {
				t.Fatal(err)
			}
			op := Operation{Phase: "recovery_required", RecoveryPrevious: true, Previous: previous}
			switch mismatch {
			case "version":
				op.Previous.Release.Version = "v0.8.2"
			case "size":
				op.Previous.Artifact.Bytes++
			case "hash":
				op.Previous.Artifact.SHA256 = fmt.Sprintf("%x", sha256.Sum256([]byte("bad")))
			case "missing-hash":
				op.Previous.Artifact.SHA256 = ""
			case "converted":
				op.StateMutation = true
			case "unmarked":
				op.RecoveryPrevious = false
			}
			if err := saveOperation(dir, op); err != nil {
				t.Fatal(err)
			}
			if _, err := Recover(ctx, dir, h); err == nil || h.active || h.locked {
				t.Fatal("unsafe recovery accepted")
			}
		})
	}
}

func TestInterruptedUpgradeRequiresRecovery(t *testing.T) {
	for _, phase := range []string{"prepared", "stopping", "capturing", "backup_verified", "replacing", "starting", "verifying", "recovery_required"} {
		t.Run(phase, func(t *testing.T) {
			dir := t.TempDir()
			if err := saveOperation(dir, Operation{ID: "existing", Phase: phase}); err != nil {
				t.Fatal(err)
			}
			host := &transactionHost{dir: dir, active: true}
			if _, err := Apply(context.Background(), dir, Candidate{}, host); err == nil {
				t.Fatal("ignored interrupted operation")
			}
			if !host.active {
				t.Fatal("touched service before recovery decision")
			}
		})
	}
}

func TestRecoverInterruptedUpgrade(t *testing.T) {
	for _, phase := range []string{"prepared", "stopping", "capturing", "backup_verified", "replacing", "starting", "verifying", "recovery_required"} {
		for _, installed := range []string{"old", "new", "unexpected"} {
			t.Run(phase+"/"+installed, func(t *testing.T) {
				dir := t.TempDir()
				host := &transactionHost{dir: dir}
				candidate := func(contents, version string) Candidate {
					return Candidate{Release: Manifest{Version: version}, Artifact: Artifact{SHA256: fmt.Sprintf("%x", sha256.Sum256([]byte(contents))), Bytes: int64(len(contents))}}
				}
				op := Operation{ID: "fixture", Phase: phase, Previous: candidate("old", "v0.8.1"), Candidate: candidate("new", "v0.9.0")}
				if err := os.WriteFile(filepath.Join(dir, "installed"), []byte(installed), 0600); err != nil {
					t.Fatal(err)
				}
				if err := saveOperation(dir, op); err != nil {
					t.Fatal(err)
				}
				before := phase == "prepared" || phase == "stopping" || phase == "capturing" || phase == "backup_verified"
				allowed := installed == "old" && (before || phase == "replacing") || installed == "new" && !before
				result, err := Recover(context.Background(), dir, host)
				if (err == nil) != allowed {
					t.Fatalf("allowed=%v error=%v", allowed, err)
				}
				if allowed && (!host.active || host.locked) {
					t.Fatal("recovery did not start the unlocked service")
				}
				if !allowed && host.active {
					t.Fatal("mismatching binary was started")
				}
				if allowed && ((installed == "new" && result.Phase != "completed") || (installed == "old" && result.Phase != "failed_before_replace")) {
					t.Fatalf("wrong terminal phase %s", result.Phase)
				}
			})
		}
	}
}
