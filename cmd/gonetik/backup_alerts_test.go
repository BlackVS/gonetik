package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"github.com/BlackVS/gonetik/internal/capability"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/BlackVS/gonetik/internal/config"
	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
)

func TestBackupAlertsCLIShowsDeliveryWithoutSecrets(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("GONETIK_DATA_DIR", dir)
	t.Setenv("GONETIK_NOTIFY__BACKUP_ALERTS", "false")
	st, err := sqlite.Open(filepath.Join(dir, "gonetik.db"))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	device, err := st.CreateDevice(ctx, domain.Device{Name: "fixture", Address: "127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	def, err := st.CreateJobDef(ctx, domain.JobDefinition{Name: "fixture", Kind: domain.JobConfigBackup})
	if err != nil {
		t.Fatal(err)
	}
	run, _, err := st.EnqueueRun(ctx, domain.JobConfigBackup, device, def)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = st.MarkRunning(ctx, run); err != nil {
		t.Fatal(err)
	}
	if err = st.FinishBackupRun(ctx, run, domain.JobFailed, "private-output", "private-error", ""); err != nil {
		t.Fatal(err)
	}
	st.Close()
	var out bytes.Buffer
	cfgPath := ""
	cmd := backupCmd(&cfgPath)
	cmd.SetOut(&out)
	cmd.SetArgs([]string{"alerts", "--limit", "1"})
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	var alerts []sqlite.BackupAlert
	if err := json.Unmarshal(out.Bytes(), &alerts); err != nil {
		t.Fatal(err)
	}
	if len(alerts) != 1 || alerts[0].DeliveryState != "pending" || alerts[0].RunID != run || alerts[0].Attempts != 0 {
		t.Fatalf("CLI: %s", out.String())
	}
	if strings.Contains(out.String(), "private-") {
		t.Fatalf("leak: %s", out.String())
	}
	st, err = sqlite.Open(filepath.Join(dir, "gonetik.db"))
	if err != nil {
		t.Fatal(err)
	}
	if err := st.RouteBackupAlerts(ctx, []string{"telegram:v1:fixture", "email:v1:fixture"}); err != nil {
		t.Fatal(err)
	}
	st.Close()
	out.Reset()
	cmd = backupCmd(&cfgPath)
	cmd.SetOut(&out)
	cmd.SetArgs([]string{"alerts", "--destinations", "--limit", "10"})
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	var deliveries []sqlite.BackupAlertDelivery
	if err := json.Unmarshal(out.Bytes(), &deliveries); err != nil {
		t.Fatal(err)
	}
	if len(deliveries) != 2 || deliveries[0].Destination != "email:v1:fixture" || deliveries[1].Destination != "telegram:v1:fixture" {
		t.Fatalf("destination output: %s", out.String())
	}
	if strings.Contains(out.String(), "private-") {
		t.Fatalf("leak: %s", out.String())
	}
	checkBackupStatusWithoutSecrets(t, dir)
}

func checkBackupStatusWithoutSecrets(t *testing.T, dir string) {
	t.Helper()
	t.Setenv("GONETIK_NOTIFY__BACKUP_ALERTS", "true")
	t.Setenv("GONETIK_NOTIFY__WEBHOOK_URL", "")
	t.Setenv("GONETIK_NOTIFY__TELEGRAM__BOT_TOKEN", "")
	t.Setenv("GONETIK_NOTIFY__EMAIL__PASSWORD", "")
	for _, channel := range []string{"telegram", "email"} {
		t.Run(channel+" without service secret", func(t *testing.T) {
			cfgPath := filepath.Join(dir, channel+".yaml")
			body := fmt.Sprintf(`notify:
  backup_alerts: true
  telegram:
    enabled: %t
    chat_id: "-100123"
  email:
    enabled: %t
    address: "smtp.example.test:465"
    mode: tls
    username: "fixture"
    from: "sender@example.test"
    to: "recipient@example.test"
`, channel == "telegram", channel == "email")
			if err := os.WriteFile(cfgPath, []byte(body), 0600); err != nil {
				t.Fatal(err)
			}
			for _, args := range [][]string{{"alerts"}, {"alerts", "--destinations"}} {
				var out bytes.Buffer
				cmd := backupCmd(&cfgPath)
				cmd.SetOut(&out)
				cmd.SetArgs(args)
				if err := cmd.Execute(); err != nil {
					t.Fatalf("status required service secret: %v", err)
				}
				var outcomes []sqlite.BackupAlertDelivery
				if err := json.Unmarshal(out.Bytes(), &outcomes); err != nil {
					t.Fatal(err)
				}
				want := 0 // Both seeded outcomes have native identities, so the legacy view is empty.
				if len(args) == 2 {
					want = 2
				}
				if len(outcomes) != want {
					t.Fatalf("stored outcomes changed: %s", out.String())
				}
				if strings.Contains(out.String(), "private-") || strings.Contains(out.String(), "example.test") {
					t.Fatalf("status leaked input: %s", out.String())
				}
			}
			if _, err := config.LoadWithNotifications(cfgPath, notificationAdapters()); (err != nil) != notificationAdapters().Has(capability.Email) {
				t.Fatalf("adapter validation does not match the compiled edition: %v", err)
			}

			cfg, err := config.LoadForBackupAlertStatus(cfgPath)
			if err != nil {
				t.Fatal(err)
			}
			if notificationAdapters().Has(capability.Email) {
				if _, err := buildEngine(cfg, nil, slog.New(slog.DiscardHandler)); err == nil {
					t.Fatal("engine accepted inspection configuration without credentials")
				}
			}
			if _, err := os.Stat(cfg.MasterKeyPath()); !os.IsNotExist(err) {
				t.Fatalf("inspection or rejected engine created a master key: %v", err)
			}
		})
	}
}
