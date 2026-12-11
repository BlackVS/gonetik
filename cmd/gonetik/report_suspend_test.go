package main

import (
	"bytes"
	"context"
	"encoding/json"
	"github.com/BlackVS/gonetik/internal/capability"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/BlackVS/gonetik/internal/config"
	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/stateaccess"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
)

func TestSuspendReportsCLIOnRestoredCopy(t *testing.T) {
	for _, webhook := range []bool{false, true} {
		name := "smtp-service-secret"
		if webhook {
			name = "webhook-service-endpoint"
		}
		t.Run(name, func(t *testing.T) { testSuspendReportsRestoredCopy(t, webhook) })
	}
}

func testSuspendReportsRestoredCopy(t *testing.T, webhook bool) {
	ctx := context.Background()
	source := t.TempDir()
	sourceDB := filepath.Join(source, "gonetik.db")
	s, err := sqlite.Open(sourceDB)
	if err != nil {
		t.Fatal(err)
	}
	id, err := s.CreateJobDef(ctx, domain.JobDefinition{Name: "restored report", Kind: domain.JobReport, CronExpr: "CRON_TZ=UTC 0 5 * * 1", Enabled: true, Params: map[string]string{"sections": "storage", "recipients": "operator@example.test"}})
	if err != nil {
		t.Fatal(err)
	}
	d, err := s.JobDefByID(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = s.EnqueueReport(ctx, id, sqlite.JobDefinitionVersion(d), true); err != nil {
		t.Fatal(err)
	}
	if err = s.Close(); err != nil {
		t.Fatal(err)
	}
	restored := t.TempDir()
	t.Setenv("GONETIK_DATA_DIR", restored)
	cfg := filepath.Join(restored, "config.yaml")
	t.Setenv("GONETIK_NOTIFY__EMAIL__PASSWORD", "")
	// The service supplies the SMTP password through its own environment.
	// Offline recovery must not require that secret or construct a sender.
	yaml := "data_dir: '" + filepath.ToSlash(restored) + "'\n" + `notify:
  email:
    enabled: true
    address: "smtp.example.test:465"
    mode: tls
    username: "backup-alerts"
    from: "backup-alerts@example.test"
    to: "operator@example.test"
`
	if webhook {
		t.Setenv("GONETIK_NOTIFY__WEBHOOK_URL", "")
		yaml = "data_dir: '" + filepath.ToSlash(restored) + "'\nnotify:\n  backup_alerts: true\n"
	}
	if err = os.WriteFile(cfg, []byte(yaml), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = config.LoadWithNotifications(cfg, notificationAdapters()); err == nil && (webhook || notificationAdapters().Has(capability.Email)) {
		t.Fatal("fixture must require the missing service sender secret")
	}
	run := func(confirm bool) (string, error) {
		t.Helper()
		args := []string{"--config", cfg, "job", "suspend-reports"}
		if confirm {
			args = append(args, "--confirm")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 7*time.Second)
		defer cancel()
		if binary := os.Getenv("GONETIK_REPORT_CLI_BINARY"); binary != "" {
			out, err := exec.CommandContext(ctx, binary, args...).CombinedOutput()
			return string(out), err
		}
		cmd := rootCmd()
		cmd.SetArgs(args)
		var out bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetErr(&out)
		err := cmd.ExecuteContext(ctx)
		if err != nil {
			return out.String() + err.Error(), err
		}
		return out.String(), nil
	}
	if _, err = run(true); err == nil {
		t.Fatal("created absent database")
	}
	data, err := os.ReadFile(sourceDB)
	if err != nil {
		t.Fatal(err)
	}
	db := filepath.Join(restored, "gonetik.db")
	if err = os.WriteFile(db, data, 0600); err != nil {
		t.Fatal(err)
	}
	if out, err := run(false); err == nil || !strings.Contains(out, "--confirm") {
		t.Fatal(out, err)
	}
	live, err := sqlite.Open(db)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { live.Close() })
	if out, err := run(true); err == nil || !strings.Contains(out, "busy") {
		t.Fatal("live owner bypassed", out, err)
	}
	live.Close()
	out, err := run(true)
	if err != nil {
		t.Fatal(out, err)
	}
	var result sqlite.ReportSuspension
	if err = json.Unmarshal([]byte(out), &result); err != nil || result.DisabledSchedules != 1 || result.CancelledRuns != 1 {
		t.Fatal(out, err)
	}
	restoredStore, err := sqlite.Open(db)
	if err != nil {
		t.Fatal(err)
	}
	d, err = restoredStore.JobDefByID(ctx, id)
	if err != nil || d.Enabled {
		t.Fatal(d, err)
	}
	if _, err = restoredStore.RequeueStale(ctx); err != nil {
		t.Fatal(err)
	}
	runs, err := restoredStore.ListRuns(ctx, 10)
	if err != nil || len(runs) != 1 || runs[0].State != domain.JobCancelled {
		t.Fatal(runs, err)
	}
	restoredStore.Close()
	original, err := sqlite.Open(sourceDB)
	if err != nil {
		t.Fatal(err)
	}
	d, err = original.JobDefByID(ctx, id)
	if err != nil || !d.Enabled {
		t.Fatal("source changed", d, err)
	}
	original.Close()
	if err = os.WriteFile(filepath.Join(restored, stateaccess.RecoveryMarker), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if out, err := run(true); err == nil || !strings.Contains(out, "recovery") {
		t.Fatal("recovery gate bypassed", out, err)
	}
	if _, err = os.Stat(filepath.Join(restored, "master.key")); !os.IsNotExist(err) {
		t.Fatal("created a key", err)
	}
}
