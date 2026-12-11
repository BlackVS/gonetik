package recoveryexport

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/BlackVS/gonetik/internal/stateaccess"
)

func recoveryStageFixture(t *testing.T) (InstanceRecoveryStageOptions, InstanceManifest, map[string][]byte, []byte) {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("Linux private recovery profile")
	}
	m, payload, key, identity := instanceFixture(t)
	raw, err := json.Marshal(m)
	require(t, err)
	cipher := encryptValidation(t, instancePlain(t, raw, m.Files, payload, key), identity)
	parent := t.TempDir()
	require(t, os.Chmod(parent, 0700))
	archive := filepath.Join(parent, "source.tar.age")
	require(t, os.WriteFile(archive, cipher, 0600))
	limits := DefaultInstanceValidationLimits()
	limits.CiphertextBytes = int64(len(cipher))
	limits.PayloadBytes = 4096
	limits.ManifestBytes = 4096
	return InstanceRecoveryStageOptions{OperationDirectory: filepath.Join(parent, "operation"), Archive: archive, Identity: identity, Signer: key.Public().(ed25519.PublicKey), Limits: limits}, m, payload, cipher
}
func recoveryStageNoSpaceLimit(string, int64) error { return nil }

func TestInstanceRecoveryStageLifecycle(t *testing.T) {
	o, m, payload, cipher := recoveryStageFixture(t)
	result, err := stageInstanceRecovery(t.Context(), o, recoveryStageNoSpaceLimit)
	require(t, err)
	if result.Phase != "staged" || result.Files != len(payload) {
		t.Fatal(result)
	}
	for name, want := range payload {
		path := filepath.Join(result.PayloadDirectory, filepath.FromSlash(name))
		got, err := os.ReadFile(path)
		require(t, err)
		if !bytes.Equal(got, want) {
			t.Fatal(name, "changed")
		}
		info, err := os.Stat(path)
		require(t, err)
		if info.Mode().Perm() != 0600 {
			t.Fatal("nonprivate/executable payload", name)
		}
	}
	for _, path := range []string{result.PayloadDirectory, filepath.Join(result.PayloadDirectory, "state")} {
		if _, err = stateaccess.Open(t.Context(), path, true); !errors.Is(err, stateaccess.ErrRecoveryPending) {
			t.Fatal("gate absent", err)
		}
	}
	require(t, os.Remove(o.Archive))
	o.Archive = ""
	retried, err := stageInstanceRecovery(t.Context(), o, recoveryStageNoSpaceLimit)
	require(t, err)
	if retried != result {
		t.Fatal("retry differs")
	}
	// A successful retry checks the actual plaintext, not just the phase.
	db := filepath.Join(result.PayloadDirectory, "state/database")
	require(t, os.WriteFile(db, bytes.Repeat([]byte{'x'}, len(payload["state/database"])), 0600))
	if _, err = stageInstanceRecovery(t.Context(), o, recoveryStageNoSpaceLimit); err == nil {
		t.Fatal("corrupt staged payload accepted")
	}
	require(t, os.WriteFile(db, payload["state/database"], 0600))
	require(t, DiscardInstanceRecoveryStaging(t.Context(), o.OperationDirectory))
	require(t, DiscardInstanceRecoveryStaging(t.Context(), o.OperationDirectory))
	if _, err = os.Stat(db); !os.IsNotExist(err) {
		t.Fatal("plaintext remains")
	}
	retained, err := os.ReadFile(filepath.Join(o.OperationDirectory, "archive.tar.age"))
	require(t, err)
	if !bytes.Equal(retained, cipher) {
		t.Fatal("ciphertext removed or changed")
	}
	restaged, err := stageInstanceRecovery(t.Context(), o, recoveryStageNoSpaceLimit)
	require(t, err)
	if restaged != result {
		t.Fatal("restaging changed provenance")
	}
	require(t, verifyRecoveryStage(t.Context(), o.OperationDirectory, m))
}

func TestInstanceRecoveryStageRefusesUnauthenticatedOutput(t *testing.T) {
	for _, kind := range []string{"late corruption", "truncated", "wrong signer", "wrong identity", "limit", "cancelled", "low space", "reserved path", "traversal", "bad payload"} {
		t.Run(kind, func(t *testing.T) {
			o, m, payload, cipher := recoveryStageFixture(t)
			ctx := t.Context()
			space := recoveryStageNoSpaceLimit
			switch kind {
			case "late corruption":
				cipher[len(cipher)-1] ^= 1
			case "truncated":
				cipher = cipher[:len(cipher)-1]
			case "wrong signer":
				o.Signer = bytes.Repeat([]byte{1}, 32)
			case "wrong identity":
				_, _, _, o.Identity = instanceFixture(t)
			case "limit":
				o.Limits.PayloadBytes = 1
			case "cancelled":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			case "low space":
				space = func(string, int64) error { return errors.New("no capacity") }
			case "reserved path", "traversal", "bad payload":
				_, _, key, _ := instanceFixture(t)
				if kind == "reserved path" {
					payload["state/"+stateaccess.RecoveryMarker] = []byte("collision")
					instanceFixtureFiles(&m, payload)
				}
				if kind == "traversal" {
					m.Files[0].Path = "deployment/../outside"
				}
				raw, err := json.Marshal(m)
				require(t, err)
				if kind == "bad payload" {
					payload["state/database"] = bytes.Repeat([]byte{1}, len(payload["state/database"]))
				}
				cipher = encryptValidation(t, instancePlain(t, raw, m.Files, payload, key), o.Identity)
				o.Limits.CiphertextBytes = int64(len(cipher))
			}
			require(t, os.WriteFile(o.Archive, cipher, 0600))
			if _, err := stageInstanceRecovery(ctx, o, space); err == nil {
				t.Fatal("invalid operation accepted")
			}
			if _, err := os.Lstat(filepath.Join(o.OperationDirectory, "payloads")); !os.IsNotExist(err) {
				t.Fatal("plaintext tree created before complete validation", err)
			}
		})
	}
}

func TestInstanceRecoveryStageCleanupOwnsOnlyInventory(t *testing.T) {
	for _, kind := range []string{"extra file", "symlink", "hard link", "ciphertext corruption"} {
		t.Run(kind, func(t *testing.T) {
			o, _, _, _ := recoveryStageFixture(t)
			result, err := stageInstanceRecovery(t.Context(), o, recoveryStageNoSpaceLimit)
			require(t, err)
			extra := filepath.Join(result.PayloadDirectory, "state/unowned")
			switch kind {
			case "extra file":
				require(t, os.WriteFile(extra, []byte("keep"), 0600))
			case "symlink":
				require(t, os.Symlink(t.TempDir(), extra))
			case "hard link":
				require(t, os.Link(filepath.Join(result.PayloadDirectory, "state/database"), filepath.Join(t.TempDir(), "alias")))
			case "ciphertext corruption":
				require(t, os.WriteFile(filepath.Join(o.OperationDirectory, "archive.tar.age"), []byte("bad"), 0600))
			}
			if err = DiscardInstanceRecoveryStaging(t.Context(), o.OperationDirectory); err == nil {
				t.Fatal("unsafe cleanup accepted")
			}
			if _, err = os.Stat(filepath.Join(result.PayloadDirectory, "state/master-key")); err != nil {
				t.Fatal("deleted before full cleanup preflight", err)
			}
		})
	}
}

func TestInstanceRecoveryStageInterruptedExtraction(t *testing.T) {
	o, m, _, _ := recoveryStageFixture(t)
	result, err := stageInstanceRecovery(t.Context(), o, recoveryStageNoSpaceLimit)
	require(t, err)
	// Recreate an interrupted extractor: an authenticated manifest, a short file,
	// missing later files, and the durable extracting phase.
	record, err := readRecoveryStageRecord(o.OperationDirectory)
	require(t, err)
	record.Phase = "extracting"
	require(t, writeRecoveryStageRecord(o.OperationDirectory, record))
	require(t, os.WriteFile(filepath.Join(result.PayloadDirectory, "state/database"), []byte("partial"), 0600))
	require(t, os.Remove(filepath.Join(result.PayloadDirectory, "state/master-key")))
	o.Archive = ""
	if _, err = stageInstanceRecovery(t.Context(), o, recoveryStageNoSpaceLimit); err == nil || !strings.Contains(err.Error(), "discard") {
		t.Fatal("partial stage accepted", err)
	}
	require(t, DiscardInstanceRecoveryStaging(t.Context(), o.OperationDirectory))
	_, err = stageInstanceRecovery(t.Context(), o, recoveryStageNoSpaceLimit)
	require(t, err)
	require(t, verifyRecoveryStage(t.Context(), o.OperationDirectory, m))
	// A retry must use the original trust identity and cannot silently switch input.
	o.Signer = bytes.Repeat([]byte{2}, 32)
	if _, err = stageInstanceRecovery(t.Context(), o, recoveryStageNoSpaceLimit); err == nil {
		t.Fatal("changed trusted signer accepted")
	}
}

func TestInstanceRecoveryStageCancellationAndOwnership(t *testing.T) {
	o, _, _, _ := recoveryStageFixture(t)
	ctx, cancel := context.WithCancel(t.Context())
	calls := 0
	_, err := stageInstanceRecovery(ctx, o, func(string, int64) error {
		calls++
		if calls == 2 {
			cancel()
		}
		return nil
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatal("cancellation lost", err)
	}
	// Cleanup can recover a crash/cancellation after the extracting checkpoint.
	require(t, DiscardInstanceRecoveryStaging(t.Context(), o.OperationDirectory))
	o.Archive = ""
	owner, err := stateaccess.Open(t.Context(), o.OperationDirectory, true)
	require(t, err)
	busy, cancelBusy := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancelBusy()
	if err = DiscardInstanceRecoveryStaging(busy, o.OperationDirectory); err == nil {
		t.Fatal("cleanup bypassed operation ownership")
	}
	require(t, owner.Close())
	_, err = stageInstanceRecovery(t.Context(), o, recoveryStageNoSpaceLimit)
	require(t, err)
	// A changed manifest cannot be presented as a completed verified retry.
	require(t, os.WriteFile(filepath.Join(o.OperationDirectory, "manifest.sig"), bytes.Repeat([]byte{0}, 64), 0600))
	if _, err = stageInstanceRecovery(t.Context(), o, recoveryStageNoSpaceLimit); err == nil {
		t.Fatal("changed metadata accepted")
	}
}

func TestInstanceRecoveryStageNoOverwrite(t *testing.T) {
	o, _, _, _ := recoveryStageFixture(t)
	require(t, os.Mkdir(o.OperationDirectory, 0700))
	sentinel := filepath.Join(o.OperationDirectory, "keep")
	require(t, os.WriteFile(sentinel, []byte("existing destination"), 0600))
	if _, err := stageInstanceRecovery(t.Context(), o, recoveryStageNoSpaceLimit); err == nil {
		t.Fatal("existing directory accepted")
	}
	got, err := os.ReadFile(sentinel)
	require(t, err)
	if string(got) != "existing destination" {
		t.Fatal("destination changed")
	}
}
