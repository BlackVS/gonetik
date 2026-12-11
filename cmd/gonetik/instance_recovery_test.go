package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/BlackVS/gonetik/internal/stateaccess"
)

func TestInstanceRecoveryGateCLI(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("GONETIK_DATA_DIR", dir)
	marker := filepath.Join(dir, stateaccess.RecoveryMarker)
	if err := os.WriteFile(marker, nil, 0600); err != nil {
		t.Fatal(err)
	}
	run := func(args ...string) (string, error) {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		if binary := os.Getenv("GONETIK_INSTANCE_CLI_BINARY"); binary != "" {
			output, err := exec.CommandContext(ctx, binary, args...).CombinedOutput()
			return string(output), err
		}
		cmd := rootCmd()
		var output bytes.Buffer
		cmd.SetOut(&output)
		cmd.SetErr(&output)
		cmd.SetArgs(args)
		err := cmd.ExecuteContext(ctx)
		if err != nil {
			return err.Error(), err
		}
		return output.String(), nil
	}
	for _, args := range [][]string{
		{"serve"}, {"serve"}, {"mcp"}, {"tui"}, {"device", "list"},
		{"backup", "alerts"}, {"key", "rotate", "--confirm"},
		{"instance", "signing-key", "init", "--confirm"}, {"device", "certificates", "fixture"},
		{"instance", "recovery", "estimate"},
	} {
		output, err := run(args...)
		if err == nil || !strings.Contains(output, stateaccess.ErrRecoveryPending.Error()) {
			t.Fatalf("%v did not refuse recovery state: %v %s", args, err, output)
		}
	}
	if _, _, _, err := openRecovery(t.Context(), "", true); !errors.Is(err, stateaccess.ErrRecoveryPending) {
		t.Fatal("portable recovery destination bypassed quarantine", err)
	}
	// The selected environment directory overrides a different configured path.
	configPath := filepath.Join(t.TempDir(), "config.json")
	raw, _ := json.Marshal(map[string]string{"data_dir": filepath.Join(t.TempDir(), "absent")})
	if err := os.WriteFile(configPath, raw, 0600); err != nil {
		t.Fatal(err)
	}
	if output, err := run("--config", configPath, "serve"); err == nil || !strings.Contains(output, stateaccess.ErrRecoveryPending.Error()) {
		t.Fatal("configuration selection bypassed quarantine", err, output)
	}
	output, err := run("--config", "missing-config.yaml", "instance", "recovery", "status", "--data-dir", dir)
	if err != nil || strings.TrimSpace(output) != `{"quarantined":true}` {
		t.Fatal("offline status failed", err, output)
	}
	if _, err = run("instance", "recovery", "status"); err == nil {
		t.Fatal("status accepted an implicit directory")
	}
	if _, err = run("instance", "recovery", "status", "--data-dir", filepath.Join(dir, "missing")); err == nil {
		t.Fatal("status accepted a missing directory")
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 || entries[0].Name() != stateaccess.RecoveryMarker {
		t.Fatal("quarantined commands created state", err)
	}
	plain := t.TempDir()
	output, err = run("instance", "recovery", "status", "--data-dir", plain)
	if err != nil || strings.TrimSpace(output) != `{"quarantined":false}` {
		t.Fatal("unmarked status failed", err, output)
	}
	entries, err = os.ReadDir(plain)
	if err != nil || len(entries) != 0 {
		t.Fatal("offline status created state", err)
	}
	t.Log("PASS: quarantine refuses daemon, MCP, TUI, rotation and state commands before any database, key or lock creation; explicit status stays offline")
}
