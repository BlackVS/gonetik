package config

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestCaptureJSONRoundTrip(t *testing.T) {
	t.Setenv("GONETIK_JOBS__WORKERS", "3")
	cfg, err := LoadForBackupAlertStatus("")
	if err != nil {
		t.Fatal(err)
	}
	cfg.Notify.Telegram.BotToken = "synthetic-token"
	cfg.Notify.Email.Password = "synthetic-password"
	cfg.Notify.WebhookURL = "https://example.invalid/hook"
	raw, err := CaptureJSON(*cfg)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "config.json")
	if err = os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadForBackupAlertStatus(path)
	if err != nil || !reflect.DeepEqual(cfg, loaded) {
		t.Fatalf("configuration round trip mismatch: %v", err)
	}
}
