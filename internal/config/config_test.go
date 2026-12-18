package config

import (
	"errors"
	"github.com/BlackVS/gonetik/internal/notify"
	"os"
	"path/filepath"
	"testing"
)

func TestReportSuspensionDoesNotRequireServiceDestination(t *testing.T) {
	t.Setenv("GONETIK_NOTIFY__BACKUP_ALERTS", "true")
	t.Setenv("GONETIK_NOTIFY__WEBHOOK_URL", "")
	t.Setenv("GONETIK_NOTIFY__TELEGRAM__ENABLED", "false")
	t.Setenv("GONETIK_NOTIFY__EMAIL__ENABLED", "false")
	if _, err := LoadForReportSuspension(""); err != nil {
		t.Fatal(err)
	}
	for _, load := range []func(string) (*Config, error){Load, LoadForBackupAlertStatus} {
		if _, err := load(""); err == nil {
			t.Fatal("existing caller lost destination validation")
		}
	}
	t.Setenv("GONETIK_AUTH__REQUIRE_2FA", "invalid")
	if _, err := LoadForReportSuspension(""); err == nil {
		t.Fatal("offline loading lost unrelated validation")
	}
}

func TestBackupAlertStatusKeepsOrdinaryValidation(t *testing.T) {
	t.Setenv("GONETIK_NOTIFY__BACKUP_ALERTS", "true")
	t.Setenv("GONETIK_NOTIFY__WEBHOOK_URL", "")
	t.Setenv("GONETIK_NOTIFY__TELEGRAM__ENABLED", "true")
	t.Setenv("GONETIK_NOTIFY__TELEGRAM__BOT_TOKEN", "")
	t.Setenv("GONETIK_NOTIFY__TELEGRAM__CHAT_ID", "@invalid-for-dispatch")
	t.Setenv("GONETIK_NOTIFY__EMAIL__ENABLED", "false")
	if _, err := LoadForBackupAlertStatus(""); err != nil {
		t.Fatalf("inspection required sender preflight: %v", err)
	}
	if _, err := Load(""); err != nil {
		t.Fatal("core configuration validated an absent adapter", err)
	}
	rejected := errors.New("invalid sender fixture")
	registry, err := notify.NewRegistry(notify.Factories{Telegram: func(notify.Settings) (notify.Notifier, error) { return nil, rejected }})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := LoadWithNotifications("", registry); !errors.Is(err, rejected) {
		t.Fatal("composed loading skipped sender preflight", err)
	}
	for _, tc := range []struct{ name, key, value string }{
		{"worker count", "GONETIK_JOBS__WORKERS", "0"},
		{"destination selection", "GONETIK_NOTIFY__TELEGRAM__ENABLED", "false"},
		{"authentication mode", "GONETIK_AUTH__REQUIRE_2FA", "invalid"},
		{"external URL", "GONETIK_API__EXTERNAL_URL", "http://example.test"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(tc.key, tc.value)
			if _, err := LoadForBackupAlertStatus(""); err == nil {
				t.Fatal("inspection skipped ordinary validation")
			}
		})
	}
	t.Setenv("GONETIK_NOTIFY__BACKUP_ALERTS", "false")
	t.Setenv("GONETIK_NOTIFY__BACKUP_OVERDUE", "true")
	if _, err := LoadForBackupAlertStatus(""); err == nil {
		t.Fatal("inspection accepted overdue without incident alerts")
	}
}

func TestBackupOverdueRequiresAlerts(t *testing.T) {
	t.Setenv("GONETIK_NOTIFY__BACKUP_OVERDUE", "true")
	t.Setenv("GONETIK_NOTIFY__BACKUP_ALERTS", "false")
	if _, err := Load(""); err == nil {
		t.Fatal("overdue enabled without incident alerts")
	}
	t.Setenv("GONETIK_NOTIFY__BACKUP_ALERTS", "true")
	t.Setenv("GONETIK_NOTIFY__WEBHOOK_URL", "http://127.0.0.1:12345")
	cfg, err := Load("")
	if err != nil || !cfg.Notify.BackupOverdue {
		t.Fatalf("opt-in: %+v %v", cfg, err)
	}
}

func TestBackupAlertsRequireDestination(t *testing.T) {
	t.Setenv("GONETIK_NOTIFY__BACKUP_ALERTS", "true")
	t.Setenv("GONETIK_NOTIFY__WEBHOOK_URL", "")
	if _, err := Load(""); err == nil {
		t.Fatal("alerts enabled without a destination")
	}
	t.Setenv("GONETIK_NOTIFY__WEBHOOK_URL", "http://127.0.0.1:12345")
	cfg, err := Load("")
	if err != nil || !cfg.Notify.BackupAlerts {
		t.Fatalf("opt-in: %+v %v", cfg, err)
	}
}

func TestDefaults(t *testing.T) {
	cfg, err := Load("")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.API.Listen != "127.0.0.1:9443" || cfg.Jobs.Workers != 8 || cfg.Log.Level != "info" {
		t.Fatalf("defaults: %+v", cfg)
	}
	if cfg.DataDir == "" || cfg.DBPath() == "" {
		t.Fatal("empty data dir defaults")
	}
}

func TestAuthValidation(t *testing.T) {
	t.Setenv("GONETIK_AUTH__REQUIRE_2FA", "admins")
	cfg, err := Load("")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Auth.Require2FA != "admins" {
		t.Fatalf("require_2fa: %q", cfg.Auth.Require2FA)
	}

	t.Setenv("GONETIK_AUTH__REQUIRE_2FA", "everyone")
	if _, err := Load(""); err == nil {
		t.Fatal("bad require_2fa enum accepted")
	}
}

func TestExternalURLValidation(t *testing.T) {
	t.Setenv("GONETIK_API__EXTERNAL_URL", "https://gonetik.example:9443")
	cfg, err := Load("")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.API.ExternalURL != "https://gonetik.example:9443" {
		t.Fatalf("external_url: %q", cfg.API.ExternalURL)
	}

	for _, bad := range []string{"http://gonetik.example", "gonetik.example", "https://gonetik.example/ui"} {
		t.Setenv("GONETIK_API__EXTERNAL_URL", bad)
		if _, err := Load(""); err == nil {
			t.Fatalf("accepted bad external_url %q", bad)
		}
	}
}

func TestEnvOverrides(t *testing.T) {
	t.Setenv("GONETIK_DATA_DIR", `C:\tmp\gonetik-test`)
	t.Setenv("GONETIK_API__LISTEN", "0.0.0.0:8443")
	t.Setenv("GONETIK_LOG__LEVEL", "debug")
	cfg, err := Load("")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.DataDir != `C:\tmp\gonetik-test` {
		t.Fatalf("data_dir: %q", cfg.DataDir)
	}
	if cfg.API.Listen != "0.0.0.0:8443" {
		t.Fatalf("api.listen: %q", cfg.API.Listen)
	}
	if cfg.Log.Level != "debug" {
		t.Fatalf("log.level: %q", cfg.Log.Level)
	}
}

func TestDoHPrivateHosts(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte("doh_private_hosts: [dns.example.org]\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil || len(cfg.DoHPrivateHosts) != 1 || cfg.DoHPrivateHosts[0] != "dns.example.org" {
		t.Fatal("private resolver configuration", err)
	}
}
