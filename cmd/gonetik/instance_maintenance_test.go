package main

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/BlackVS/gonetik/internal/stateaccess"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
)

func TestInstanceMaintenanceCLI(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("GONETIK_DATA_DIR", dir)
	cfg := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(cfg, []byte("data_dir: '"+filepath.ToSlash(dir)+"'\n"), 0600); err != nil {
		t.Fatal(err)
	}
	run := func(args ...string) (string, error) {
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		args = append([]string{"--config", cfg, "instance", "maintenance"}, args...)
		if binary := os.Getenv("GONETIK_INSTANCE_CLI_BINARY"); binary != "" {
			out, err := exec.CommandContext(ctx, binary, args...).CombinedOutput()
			return string(out), err
		}
		c := rootCmd()
		c.SetArgs(args)
		var out bytes.Buffer
		c.SetOut(&out)
		c.SetErr(&out)
		err := c.ExecuteContext(ctx)
		if err != nil {
			return out.String() + err.Error(), err
		}
		return out.String(), nil
	}
	if _, err := run("hold", "--confirm"); err == nil {
		t.Fatal("initialized missing database")
	}
	path := filepath.Join(dir, "gonetik.db")
	s, err := sqlite.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if out, err := run("hold"); err == nil || !strings.Contains(out, "--confirm") {
		t.Fatal(out, err)
	}
	if out, err := run("hold", "--confirm"); err == nil || !strings.Contains(out, "busy") {
		t.Fatal("active service bypassed", out, err)
	}
	s.Close()
	for _, action := range []string{"hold", "resume"} {
		expected := `"held":true`
		if action == "resume" {
			expected = `"held":false`
		}
		if out, err := run(action, "--confirm"); err != nil || !strings.Contains(out, expected) {
			t.Fatal(out, err)
		}
		if out, err := run("status"); err != nil || !strings.Contains(out, expected) {
			t.Fatal(out, err)
		}
	}
	if err = os.WriteFile(filepath.Join(dir, stateaccess.RecoveryMarker), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if out, err := run("resume", "--confirm"); err == nil || !strings.Contains(out, "recovery") {
		t.Fatal("gate bypassed", out, err)
	}
	if _, err = os.Stat(filepath.Join(dir, "master.key")); !os.IsNotExist(err) {
		t.Fatal("generated key", err)
	}
}
