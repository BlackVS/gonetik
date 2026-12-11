package sqlite

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/BlackVS/gonetik/internal/domain"
)

func coverageTime(s string) time.Time {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		panic(err)
	}
	return t
}

func coverageRun(t *testing.T, st *Store, device, definition int64, kind domain.JobKind, state domain.JobState, at time.Time) int64 {
	t.Helper()
	result, err := st.db.Exec(`INSERT INTO job_runs (device_id, definition_id, kind, state, queued_at, started_at, finished_at, error, output)
		VALUES (?, ?, ?, ?, ?, ?, ?, 'private-error-body', 'private-output-body')`, device, nullID(definition), kind, state,
		at.Add(-time.Minute).Format(time.RFC3339), at.Add(-time.Minute).Format(time.RFC3339), at.Format(time.RFC3339))
	if err != nil {
		t.Fatal(err)
	}
	id, err := result.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func coverageSnapshot(t *testing.T, st *Store, device int64, sensitive bool, checked time.Time) int64 {
	t.Helper()
	id, err := st.InsertSnapshot(context.Background(), domain.ConfigSnapshot{DeviceID: device, Sensitive: sensitive, SHA256: "fixture"}, []byte{1}, []byte{2})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.db.Exec(`UPDATE config_snapshots SET taken_at = '2026-01-01T00:00:00Z', checked_at = ? WHERE id = ?`, checked.Format(time.RFC3339), id); err != nil {
		t.Fatal(err)
	}
	return id
}

func TestBackupCoverageSixDevices(t *testing.T) {
	st := openTest(t)
	ctx := context.Background()
	at := coverageTime("2026-10-28T12:00:00Z")
	sunday := coverageTime("2026-10-25T02:05:00Z")
	previous := sunday.AddDate(0, 0, -7)
	ids := map[string]int64{}
	for _, name := range []string{"empty", "unscheduled", "weekly", "overdue", "failed", "overlapping"} {
		id, err := st.CreateDevice(ctx, domain.Device{Name: name, Address: "x"})
		if err != nil {
			t.Fatal(err)
		}
		ids[name] = id
	}
	def := func(name string, kind domain.JobKind, sensitive bool, enabled bool) int64 {
		t.Helper()
		params := map[string]string{}
		if sensitive {
			params["sensitive"] = "true"
		}
		id, err := st.CreateJobDef(ctx, domain.JobDefinition{Name: name + string(kind) + params["sensitive"], Kind: kind, Enabled: enabled,
			CronExpr: "CRON_TZ=UTC 0 2 * * 0", Targets: domain.TargetSelector{Devices: []int64{ids[name]}}, Params: params})
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	for _, name := range []string{"unscheduled", "weekly", "overdue", "failed", "overlapping"} {
		checked := sunday
		if name == "overdue" {
			checked = previous
		}
		coverageSnapshot(t, st, ids[name], false, checked)
		d := def(name, domain.JobConfigBackup, false, name != "unscheduled")
		coverageRun(t, st, ids[name], d, domain.JobConfigBackup, domain.JobSucceeded, checked)
		if name == "failed" {
			coverageRun(t, st, ids[name], d, domain.JobConfigBackup, domain.JobFailed, at.Add(-time.Hour))
			coverageRun(t, st, ids[name], d, domain.JobConfigBackup, domain.JobQueued, at)
		}
	}
	sensitiveDef := def("overlapping", domain.JobConfigBackup, true, true)
	coverageSnapshot(t, st, ids["overlapping"], true, sunday)
	// A manual success and a plain scheduled success must not satisfy this definition.
	coverageRun(t, st, ids["overlapping"], 0, domain.JobConfigBackup, domain.JobSucceeded, sunday)
	binaryDef := def("overlapping", domain.JobBinaryBackup, false, true)
	_, err := st.InsertBinaryBackup(ctx, domain.BinaryBackup{DeviceID: ids["overlapping"], BlobID: "fixture", SizeBytes: 1}, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.db.Exec(`UPDATE binary_backups SET taken_at = ?`, sunday.Format(time.RFC3339)); err != nil {
		t.Fatal(err)
	}
	coverageRun(t, st, ids["overlapping"], binaryDef, domain.JobBinaryBackup, domain.JobSucceeded, sunday)
	rows, err := st.BackupCoverage(ctx, at)
	if err != nil || len(rows) != 6 {
		t.Fatalf("six devices: %d, %v", len(rows), err)
	}
	wantStatus := map[string]string{"unscheduled": "disabled", "weekly": "current", "overdue": "overdue", "failed": "failed", "overlapping": "current"}
	for _, row := range rows {
		if row.Name == "empty" {
			if len(row.Artifacts) != 0 || row.EffectiveSchedules != 0 {
				t.Fatalf("empty device covered: %+v", row)
			}
			continue
		}
		if row.Schedules[0].Status != wantStatus[row.Name] {
			t.Fatalf("%s: %+v", row.Name, row.Schedules)
		}
		if row.Name == "unscheduled" && row.EffectiveSchedules != 0 {
			t.Fatal("disabled definition provides coverage")
		}
		if row.Name == "weekly" && !row.Schedules[0].NextDue.Equal(coverageTime("2026-11-01T02:00:00Z")) {
			t.Fatalf("weekly deadline: %+v", row.Schedules[0])
		}
		if row.Name == "failed" && (row.LastFailure == nil || row.Schedules[0].Pending == nil || row.Schedules[0].LatestResult.State != domain.JobFailed) {
			t.Fatalf("retry masked failure: %+v", row)
		}
		if row.Name == "overlapping" {
			if len(row.Artifacts) != 3 || row.EffectiveSchedules != 3 || row.Schedules[1].ID != sensitiveDef || row.Schedules[1].Status != "no_success" || row.Schedules[2].Status != "current" {
				t.Fatalf("overlap masked missing success: %+v", row)
			}
		}
	}
	body, err := json.Marshal(rows)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(body), "private-") {
		t.Fatal("coverage leaked job bodies")
	}
}

func TestBackupCoverageSelectorsAndSchedules(t *testing.T) {
	st := openTest(t)
	ctx := context.Background()
	for _, name := range []string{"explicit", "group", "tag", "unselected"} {
		if _, err := st.CreateDevice(ctx, domain.Device{Name: name, Address: "x"}); err != nil {
			t.Fatal(err)
		}
	}
	group, err := st.CreateGroup(ctx, "fixture", false)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.AddGroupMember(ctx, group, 2); err != nil {
		t.Fatal(err)
	}
	if err := st.SetDeviceTags(ctx, 3, []string{"fixture"}); err != nil {
		t.Fatal(err)
	}
	selected := domain.TargetSelector{Devices: []int64{1, 2}, Groups: []string{"fixture"}, Tags: []string{"fixture"}}
	for _, d := range []domain.JobDefinition{
		{Name: "selected", Kind: domain.JobConfigBackup, Enabled: true, CronExpr: "@weekly", Targets: selected},
		{Name: "disabled-all", Kind: domain.JobBinaryBackup, CronExpr: "@weekly"},
		{Name: "invalid-all", Kind: domain.JobConfigBackup, Enabled: true, CronExpr: "bad"},
		{Name: "empty-all", Kind: domain.JobConfigBackup, Enabled: true},
		{Name: "impossible-all", Kind: domain.JobConfigBackup, Enabled: true, CronExpr: "0 0 30 2 *"},
		{Name: "not-backup", Kind: domain.JobFacts, Enabled: true, CronExpr: "@weekly"},
	} {
		if _, err := st.CreateJobDef(ctx, d); err != nil {
			t.Fatal(err)
		}
	}
	rows, err := st.BackupCoverage(ctx, coverageTime("2026-10-28T12:00:00Z"))
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range rows {
		want := 1
		count := 5
		if row.Name == "unselected" {
			want = 0
			count = 4
		}
		if row.EffectiveSchedules != want || len(row.Schedules) != count {
			t.Fatalf("selector union/all: %+v", row)
		}
		for _, s := range row.Schedules {
			if s.Name == "selected" && s.Status != "no_backup" {
				t.Fatalf("missing artifact: %+v", s)
			}
			if strings.HasPrefix(s.Name, "invalid") || strings.HasPrefix(s.Name, "impossible") {
				if s.Status != "invalid_schedule" {
					t.Fatalf("invalid: %+v", s)
				}
			}
		}
	}
}

func TestBackupScheduleTimingAndMissingArtifact(t *testing.T) {
	at := coverageTime("2026-10-28T12:00:00Z")
	h := backupRunHistory{success: domain.JobRun{ID: 1, StartedAt: at.Add(-time.Hour), FinishedAt: at.Add(-time.Minute)}}
	artifacts := []BackupArtifact{{Type: "plain", ID: 1, CheckedAt: at}}
	def := domain.JobDefinition{Kind: domain.JobConfigBackup, Enabled: true, CronExpr: "@every 168h"}
	if c := evaluateBackupSchedule(def, h, artifacts, at); c.Status != "timing_unknown" || !c.Effective || !c.NextDue.IsZero() {
		t.Fatalf("interval phase invented: %+v", c)
	}
	def.CronExpr = "CRON_TZ=UTC 0 12 * * *"
	if c := evaluateBackupSchedule(def, h, artifacts, at); c.Status != "overdue" || !c.NextDue.Equal(at) {
		t.Fatalf("exact deadline: %+v", c)
	}
	artifacts[0].CheckedAt = at.Add(-2 * time.Hour)
	if c := evaluateBackupSchedule(def, h, artifacts, at); c.Status != "backup_missing" {
		t.Fatalf("old artifact falsely covered: %+v", c)
	}
	if c := evaluateBackupSchedule(def, h, nil, at); c.Status != "no_backup" {
		t.Fatalf("deleted artifact falsely covered: %+v", c)
	}
}

func TestBackupScheduleExplicitTimezone(t *testing.T) {
	// UTC midnight and a fixed-offset zone's midnight are different deadlines;
	// use the same parser and local-time input contract as the running scheduler.
	at := coverageTime("2026-10-28T01:00:00Z")
	h := backupRunHistory{success: domain.JobRun{ID: 1, StartedAt: at.Add(-6 * time.Hour), FinishedAt: at.Add(-5 * time.Hour)}}
	a := []BackupArtifact{{Type: "plain", ID: 1, CheckedAt: at.Add(-5 * time.Hour)}}
	def := domain.JobDefinition{Kind: domain.JobConfigBackup, Enabled: true, CronExpr: "CRON_TZ=UTC 0 0 * * *"}
	if c := evaluateBackupSchedule(def, h, a, at); c.Status != "overdue" {
		t.Fatalf("UTC deadline: %+v", c)
	}
	def.CronExpr = "CRON_TZ=Etc/GMT+5 0 0 * * *"
	if c := evaluateBackupSchedule(def, h, a, at); c.Status != "current" || !c.NextDue.Equal(coverageTime("2026-10-28T05:00:00Z")) {
		t.Fatalf("explicit timezone: %+v", c)
	}
}
