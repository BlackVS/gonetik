package jobs

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/BlackVS/gonetik/internal/capability"
	"github.com/BlackVS/gonetik/internal/config"
	"github.com/BlackVS/gonetik/internal/domain"
	"reflect"

	"github.com/BlackVS/gonetik/internal/notify"
	"github.com/BlackVS/gonetik/internal/secret"
	"github.com/BlackVS/gonetik/internal/store/sqlite"

	"testing"
	"time"
)

func TestMissingAdaptersPreserveSealedNotificationSettingsOnEdit(t *testing.T) {
	ctx := context.Background()
	e, st := testEngine(t, nil, nil)
	e.NotificationAdapters = notify.Registry{}
	var err error
	e.Box, err = secret.New(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	retained := config.Notifications{BackupAlerts: true, SecurityAlerts: true}
	retained.Email.Enabled = true
	retained.Email.Address = "invalid retained SMTP endpoint"
	retained.Email.Password = "retained-secret"
	retained.Email.TrustedCAPEM = "invalid retained trust"
	retained.Telegram.Enabled = true
	retained.Telegram.BotToken = "retained-token"
	retained.Telegram.ChatID = "invalid retained destination"
	body, err := json.Marshal(retained)
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := e.Box.Seal(body, secret.NotificationSettingsAAD())
	if err != nil {
		t.Fatal(err)
	}
	if err = st.SaveNotificationSettings(ctx, 0, sealed, "fixture"); err != nil {
		t.Fatal(err)
	}
	current, revision, err := e.NotificationSettings(ctx)
	if err != nil || revision != 1 {
		t.Fatal("inactive adapter validated credentials", err)
	}
	destinations, err := e.NotificationAdapters.Destinations(current)
	if err != nil || destinations == nil || len(destinations) != 0 {
		t.Fatal("missing adapters became a delivery destination", err)
	}
	current.BackupOverdue = true
	if err = e.SaveNotificationSettings(ctx, current, revision, "operator"); err != nil {
		t.Fatal(err)
	}
	after, revision, err := e.NotificationSettings(ctx)
	if err != nil || revision != 2 || after.Email != retained.Email || after.Telegram != retained.Telegram || !after.BackupAlerts || !after.SecurityAlerts || !after.BackupOverdue {
		t.Fatal("editing common policy changed retained delivery settings", err)
	}
	after.Email.Password = "replacement"
	err = e.SaveNotificationSettings(ctx, after, revision, "operator")
	var missing *capability.Unavailable
	if !errors.As(err, &missing) || missing.Capability != capability.Email {
		t.Fatal("edited credentials for absent adapter", err)
	}
	_, unchangedRevision, err := e.NotificationSettings(ctx)
	if err != nil || unchangedRevision != revision {
		t.Fatal("refused edit changed settings", err)
	}
}

func TestMissingReportsRefuseBeforeAdmissionOrSend(t *testing.T) {
	ctx := context.Background()
	e, st := testEngine(t, nil, nil)
	e.Reports = nil
	id, err := st.CreateDevice(ctx, domain.Device{Name: "router", Address: "192.0.2.1"})
	if err != nil {
		t.Fatal(err)
	}
	jobID, err := st.CreateJobDef(ctx, domain.JobDefinition{Name: "report", Kind: domain.JobReport, Enabled: true,
		CronExpr: "CRON_TZ=UTC 0 5 * * 1", Targets: domain.TargetSelector{Devices: []int64{id}},
		Params: map[string]string{"sections": "backups", "recipients": "operator@example.test"}})
	if err != nil {
		t.Fatal(err)
	}
	definition, err := st.JobDefByID(ctx, jobID)
	if err != nil {
		t.Fatal(err)
	}
	requireUnavailable := func(err error) {
		t.Helper()
		var missing *capability.Unavailable
		if !errors.As(err, &missing) {
			t.Fatalf("expected capability refusal, got %v", err)
		}
	}
	for _, scheduled := range []bool{false, true} {
		run, queued, err := e.EnqueueReport(ctx, definition, scheduled)
		requireUnavailable(err)
		if run != 0 || queued {
			t.Fatal("admitted an unavailable report")
		}
	}
	runs, err := st.ListRuns(ctx, 10)
	if err != nil || len(runs) != 0 {
		t.Fatal("report refusal created a run", err)
	}
	_, err = reportTask(ctx, e, domain.JobRun{ID: 999, Kind: domain.JobReport})
	requireUnavailable(err) // Fails before reading even the retained send fence.
	_, err = e.BuildFleetReport(ctx, sqlite.ReportIntent{}, time.Now())
	requireUnavailable(err)
}

func TestRetainedCopyDeadlines(t *testing.T) {
	ctx := context.Background()
	e, st := testEngine(t, nil, nil)
	device, err := st.CreateDevice(ctx, domain.Device{Name: "fixture", Address: "fixture"})
	if err != nil {
		t.Fatal(err)
	}
	dest, err := st.SaveS3Destination(ctx, 0, 0, "fixture", "admin", func(int64) ([]byte, error) { return []byte("sealed"), nil })
	if err != nil {
		t.Fatal(err)
	}
	for _, kind := range []domain.JobKind{domain.JobExternalCopy, domain.JobConfigBackup, domain.JobBinaryBackup} {
		d := domain.JobDefinition{Name: string(kind), Kind: kind, Enabled: true, CronExpr: "CRON_TZ=UTC * * * * *", Targets: domain.TargetSelector{Devices: []int64{device}}}
		if kind == domain.JobExternalCopy {
			d.Params = map[string]string{"destination_id": fmt.Sprint(dest)}
		}
		if _, err = st.CreateJobDef(ctx, d); err != nil {
			t.Fatal(err)
		}
	}
	before, err := st.ListJobDefs(ctx)
	if err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 11, 6, 10, 0, 0, 0, time.UTC)
	check := func(minutes int, want int) {
		t.Helper()
		if err := e.checkBackupOverdue(ctx, at.Add(time.Duration(minutes)*time.Minute)); err != nil {
			t.Fatal(err)
		}
		alerts, err := st.ListBackupAlerts(ctx, 10)
		if err != nil || len(alerts) != want {
			t.Fatalf("minute %d: got %d alerts, want %d: %v", minutes, len(alerts), want, err)
		}
		for _, a := range alerts {
			if a.BackupType == "external_copy" && want < 3 {
				t.Fatal("unexpected external copy alert")
			}
		}
	}
	adapter := e.ExternalCopies
	check(0, 0)
	e.ExternalCopies = nil
	check(3, 2)
	check(6, 2)
	after, err := st.ListJobDefs(ctx)
	if err != nil || !reflect.DeepEqual(before, after) {
		t.Fatal("monitor changed definitions", err)
	}
	if adapter != nil {
		e.ExternalCopies = adapter
		check(9, 2)
		check(12, 3)
	}
}

func TestStartupLeavesUnavailableRunningWorkUntouched(t *testing.T) {
	ctx := context.Background()
	e, st := testEngine(t, &fakeDialer{session: &fakeSession{version: "7.25"}}, nil)
	e.Reports = nil
	e.ExternalCopies = nil
	e.Changes = nil
	device, err := st.CreateDevice(ctx, domain.Device{Name: "retained", Address: "fixture"})
	if err != nil {
		t.Fatal(err)
	}
	definition, err := st.CreateJobDef(ctx, domain.JobDefinition{Name: "report", Kind: domain.JobReport, CronExpr: "CRON_TZ=UTC 0 0 1 1 *", Enabled: false, Targets: domain.TargetSelector{Devices: []int64{device}}, Params: map[string]string{"sections": "backups", "recipients": "operator@example.test"}})
	if err != nil {
		t.Fatal(err)
	}
	def, err := st.JobDefByID(ctx, definition)
	if err != nil {
		t.Fatal(err)
	}
	report, queued, err := st.EnqueueReport(ctx, definition, sqlite.JobDefinitionVersion(def), false)
	if err != nil || !queued {
		t.Fatal("seed report", err)
	}
	if ok, err := st.MarkRunning(ctx, report); err != nil || !ok {
		t.Fatal("seed running", err)
	}
	before, err := st.RunByID(ctx, report)
	if err != nil {
		t.Fatal(err)
	}
	facts, queued, err := st.EnqueueRun(ctx, domain.JobFacts, device, 0)
	if err != nil || !queued {
		t.Fatal(err)
	}
	runCtx, cancel := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- e.Run(runCtx) }()
	defer func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(5 * time.Second):
			t.Error("engine did not stop")
		}
	}()
	deadline := time.Now().Add(5 * time.Second)
	for {
		run, err := st.RunByID(ctx, facts)
		if err != nil {
			t.Fatal(err)
		}
		if run.State == domain.JobSucceeded {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("available work did not run")
		}
		time.Sleep(10 * time.Millisecond)
	}
	after, err := st.RunByID(ctx, report)
	if err != nil || !reflect.DeepEqual(before, after) {
		t.Fatalf("startup rewrote retained work: before=%+v after=%+v error=%v", before, after, err)
	}
}
