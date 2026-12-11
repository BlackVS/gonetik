package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestInstanceBackupDefaultsAndOverrides(t *testing.T) {
	cfg, err := Load("")
	if err != nil || cfg.InstanceBackup.StateDir != "" || cfg.InstanceBackup.MaxAge != 8*24*time.Hour {
		t.Fatalf("defaults: %+v %v", cfg.InstanceBackup, err)
	}
	dir := t.TempDir()
	path := filepath.Join(t.TempDir(), "config.yaml")
	// Single quotes keep a Windows path literal in YAML.
	if err = os.WriteFile(path, []byte("instance_backup:\n  state_dir: '"+dir+"'\n  max_age: 36h\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err = Load(path)
	if err != nil || cfg.InstanceBackup.StateDir != dir || cfg.InstanceBackup.MaxAge != 36*time.Hour {
		t.Fatalf("file: %+v %v", cfg.InstanceBackup, err)
	}
	other := t.TempDir()
	t.Setenv("GONETIK_INSTANCE_BACKUP__STATE_DIR", other)
	t.Setenv("GONETIK_INSTANCE_BACKUP__MAX_AGE", "240h")
	cfg, err = Load(path)
	if err != nil || cfg.InstanceBackup.StateDir != other || cfg.InstanceBackup.MaxAge != 240*time.Hour {
		t.Fatalf("environment: %+v %v", cfg.InstanceBackup, err)
	}
}

func TestInstanceBackupValidation(t *testing.T) {
	for _, tc := range []struct{ name, key, value, want string }{
		{"relative directory", "GONETIK_INSTANCE_BACKUP__STATE_DIR", "state", "instance_backup.state_dir"},
		{"number without a unit", "GONETIK_INSTANCE_BACKUP__MAX_AGE", "8", "instance_backup.max_age"},
		{"below the floor", "GONETIK_INSTANCE_BACKUP__MAX_AGE", "59m", "instance_backup.max_age"},
		{"negative", "GONETIK_INSTANCE_BACKUP__MAX_AGE", "-192h", "instance_backup.max_age"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(tc.key, tc.value)
			if _, err := Load(""); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("accepted %s=%s: %v", tc.key, tc.value, err)
			}
		})
	}
	t.Setenv("GONETIK_INSTANCE_BACKUP__MAX_AGE", "8d")
	if _, err := Load(""); err == nil {
		t.Fatal("accepted a unit time.ParseDuration does not know")
	}
}

// A configuration captured before these keys existed has no instance_backup
// object. Recovery re-encodes what it decoded and requires an identical result,
// so the unset section must stay out of the capture.
func TestCaptureJSONOmitsUnsetInstanceBackup(t *testing.T) {
	raw, err := CaptureJSON(Config{})
	if err != nil || strings.Contains(string(raw), "instance_backup") {
		t.Fatalf("unset section captured: %s %v", raw, err)
	}
	var cfg Config
	cfg.InstanceBackup.MaxAge = DefaultInstanceBackupMaxAge
	raw, err = CaptureJSON(cfg)
	if err != nil || !strings.Contains(string(raw), `"instance_backup":{"max_age":691200000000000,"state_dir":""}`) {
		t.Fatalf("configured section missing: %s %v", raw, err)
	}
}
