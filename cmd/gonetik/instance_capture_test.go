package main

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/BlackVS/gonetik/internal/recoveryexport"
	"github.com/BlackVS/gonetik/internal/secret"
)

// GONETIK_INSTANCE_CLI_BINARY also qualifies this through the built executable.
func TestInstanceCaptureCheckCLI(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("GONETIK_DATA_DIR", dir)
	if _, err := secret.LoadOrCreate(filepath.Join(dir, "master.key")); err != nil {
		t.Fatal(err)
	}
	run := func(args ...string) (string, error) {
		t.Helper()
		var output bytes.Buffer
		if binary := os.Getenv("GONETIK_INSTANCE_CLI_BINARY"); binary != "" {
			process := exec.Command(binary, args...)
			process.Stdout = &output
			err := process.Run()
			return output.String(), err
		}
		cmd := rootCmd()
		cmd.SetOut(&output)
		cmd.SetErr(&bytes.Buffer{})
		cmd.SetArgs(args)
		err := cmd.Execute()
		return output.String(), err
	}
	if _, err := run("instance", "signing-key", "init", "--confirm"); err != nil {
		t.Fatal(err)
	}
	database, err := os.ReadFile(filepath.Join(dir, "gonetik.db"))
	if err != nil {
		t.Fatal(err)
	}
	output, err := run("instance", "capture", "check")
	if runtime.GOOS != "linux" {
		if err == nil || output != "" {
			t.Fatal("unsupported capture profile succeeded")
		}
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	var result recoveryexport.InstanceCaptureCheck
	if err = json.Unmarshal([]byte(output), &result); err != nil || result.Scope != "state-prerequisites" || len(result.PendingChecks) != 3 {
		t.Fatalf("invalid public prerequisite result: %v %s", err, output)
	}
	if strings.Contains(output, "PRIVATE KEY") || strings.Contains(output, "sealed_seed") || strings.Contains(output, "master.key") {
		t.Fatal("private state leaked into output")
	}
	output, err = run("instance", "capture", "plan")
	var plan recoveryexport.InstanceCapturePlan
	if err != nil || json.Unmarshal([]byte(output), &plan) != nil || plan.Scope != "capture-inventory" || len(plan.ExecutableSHA256) != 64 {
		t.Fatalf("invalid capture plan: %v %s", err, output)
	}
	for _, args := range [][]string{{"--include", "missing-equals"}, {"--max-entries", "1"}, {"--deadline", "0s"}} {
		if output, err = run(append([]string{"instance", "capture", "plan"}, args...)...); err == nil || output != "" {
			t.Fatalf("invalid plan arguments accepted: %v", args)
		}
	}
	after, err := os.ReadFile(filepath.Join(dir, "gonetik.db"))
	if err != nil || !bytes.Equal(database, after) {
		t.Fatal("CLI preflight changed existing database")
	}
	for _, deadline := range []string{"0s", "-1s", "2h"} {
		if output, err = run("instance", "capture", "check", "--deadline", deadline); err == nil || output != "" {
			t.Fatalf("invalid deadline accepted: %s", deadline)
		}
	}
	if err = os.Remove(filepath.Join(dir, "master.key")); err != nil {
		t.Fatal(err)
	}
	if output, err = run("instance", "capture", "check"); err == nil || output != "" {
		t.Fatal("missing master key accepted")
	}
	if _, err = os.Stat(filepath.Join(dir, "master.key")); !os.IsNotExist(err) {
		t.Fatal("preflight initialized a missing key")
	}
}
