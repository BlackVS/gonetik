package webui

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/BlackVS/gonetik/internal/instancebackup"
)

var backupNow = time.Date(2026, 11, 15, 12, 0, 0, 0, time.UTC)

// backupState is a state file as the coordinator writes it.
func backupState(mutate func(*instancebackup.State)) instancebackup.State {
	s := instancebackup.State{Format: "gonetik-instance-backup", Version: 2, Completed: []string{}, RetainedFailed: []string{}}
	if mutate != nil {
		mutate(&s)
	}
	return s
}

func backupSuccess(finished time.Time) *instancebackup.Attempt {
	return &instancebackup.Attempt{ID: "op-success", Operation: "op-success", Unit: "gonetik.service", Phase: instancebackup.PhaseDone,
		StartedAt: finished.Add(-10 * time.Minute), FinishedAt: finished, PauseSeconds: 41.4, SnapshotID: "snapshot-0a1b",
		Remote: &instancebackup.Remote{Key: "gonetik/instances/site/snapshot-0a1b.age", Versions: []string{"v1"},
			RetainUntil: finished.Add(90 * 24 * time.Hour), VerifiedAt: finished.Add(-time.Minute)}}
}

func writeBackupState(t *testing.T, dir string, s instancebackup.State) {
	t.Helper()
	raw, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(dir, "state.json"), raw, 0640); err != nil {
		t.Fatal(err)
	}
}

// backupDir is a state directory whose name cannot occur in a page by chance.
func backupDir(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "coordinator-state-dir")
	if err := os.Mkdir(dir, 0750); err != nil {
		t.Fatal(err)
	}
	return dir
}

// backupCard renders the Instance page and returns the backup card alone.
func backupCard(t *testing.T, info InstanceBackupInfo) string {
	t.Helper()
	_, st := testUI(t)
	root := chi.NewRouter()
	root.Mount("/ui", Handler(Config{Store: st, Sessions: fakeSessions{}, Logger: slog.New(slog.DiscardHandler),
		InstanceBackup: info, Now: func() time.Time { return backupNow }}))
	w := httptest.NewRecorder()
	root.ServeHTTP(w, httptest.NewRequest("GET", "/ui/admin?tab=instance", nil))
	body := w.Body.String()
	start := strings.Index(body, `<section id="instance-backup"`)
	if w.Code != http.StatusOK || start < 0 || !strings.Contains(body, `id="instance-active-url"`) {
		t.Fatalf("status %d, card present=%v: the page must render with the address section intact\n%s", w.Code, start >= 0, body)
	}
	card := body[start:]
	card = card[:strings.Index(card, "</section>")]
	// The state directory is host configuration: it never reaches the page.
	if info.StateDir != "" && (strings.Contains(body, info.StateDir) || strings.Contains(body, filepath.Base(info.StateDir))) {
		t.Fatalf("the page shows the configured state directory:\n%s", card)
	}
	return card
}

func wantCard(t *testing.T, card string, present, absent []string) {
	t.Helper()
	for _, s := range present {
		if !strings.Contains(card, s) {
			t.Errorf("missing %q", s)
		}
	}
	for _, s := range absent {
		if strings.Contains(card, s) {
			t.Errorf("unexpected %q", s)
		}
	}
	if t.Failed() {
		t.Fatalf("card:\n%s", card)
	}
}

// Every way the state can be unavailable is a message inside a page that
// still renders, and none of them shows a status table that could read as healthy.
func TestInstanceBackupCardExplainsUnavailableState(t *testing.T) {
	absent := filepath.Join(t.TempDir(), "never-created")
	notDirectory := filepath.Join(t.TempDir(), "a-file")
	if err := os.WriteFile(notDirectory, nil, 0640); err != nil {
		t.Fatal(err)
	}
	// A directory in the file's place cannot be read as a file on any platform.
	unreadable := backupDir(t)
	if err := os.Mkdir(filepath.Join(unreadable, "state.json"), 0750); err != nil {
		t.Fatal(err)
	}
	malformed := backupDir(t)
	if err := os.WriteFile(filepath.Join(malformed, "state.json"), []byte(`{"format":"gonetik-instance-backup","version":1,"last_success":`), 0640); err != nil {
		t.Fatal(err)
	}
	foreign := backupDir(t)
	if err := os.WriteFile(filepath.Join(foreign, "state.json"), []byte(`{"secret_access_key":"synthetic-secret-value"}`), 0640); err != nil {
		t.Fatal(err)
	}
	newer := backupDir(t)
	if err := os.WriteFile(filepath.Join(newer, "state.json"), []byte(`{"format":"gonetik-instance-backup","version":99,"completed_operations":[],"retained_failed_operations":[],"added_by_a_later_release":{"condition":"ok"}}`), 0640); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, dir, kind, pill, text string
	}{
		{"unconfigured", "", "unconfigured", "not configured", "no coordinator state directory configured"},
		{"missing directory", absent, "missing", "status unknown", "does not exist on this host"},
		{"directory is a file", notDirectory, "missing", "status unknown", "is not a directory"},
		{"unreadable", unreadable, "unreadable", "status unknown", "cannot read the backup state"},
		{"malformed", malformed, "invalid", "status unknown", "not a valid state file"},
		{"another format", foreign, "invalid", "status unknown", "not a valid state file"},
		{"newer version", newer, "newer", "status unknown", "written by a newer Gonetik release"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			card := backupCard(t, InstanceBackupInfo{StateDir: tc.dir})
			wantCard(t, card,
				[]string{`data-backup-state="` + tc.kind + `"`, `id="instance-backup-notice"`, `<span class="pill pill-idle">` + tc.pill + `</span>`, tc.text},
				[]string{`id="instance-backup-status"`, "pill-ok", "overdue", "recent", "Overdue", "synthetic-secret-value", "added_by_a_later_release"})
			// Nothing to reread until a host administrator configures the directory.
			if refresh := strings.Contains(card, `id="instance-backup-refresh"`); refresh == (tc.dir == "") {
				t.Fatalf("refresh link present=%v for %s", refresh, tc.name)
			}
		})
	}
}

// A configured directory without a state file is a coordinator that has not
// run: no success exists, so the backup is overdue rather than merely unknown.
func TestInstanceBackupCardWithoutRunsIsOverdue(t *testing.T) {
	dir := backupDir(t)
	card := backupCard(t, InstanceBackupInfo{StateDir: dir})
	wantCard(t, card,
		[]string{`data-backup-state="empty"`, "No whole-service backup run is recorded yet", `<span class="pill pill-bad">overdue</span> No successful backup is recorded; the limit is 8 days.`,
			`id="instance-backup-success">None recorded`, `id="instance-backup-attempt">None recorded`, `id="instance-backup-pending">None`, `id="instance-backup-retained">None`},
		[]string{"pill-ok", "status unknown"})
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
		t.Fatalf("reading the status created files in the state directory: %v %v", entries, err)
	}
}

func TestInstanceBackupCardShowsRecentSuccess(t *testing.T) {
	dir := backupDir(t)
	finished := backupNow.Add(-(6*24 + 3) * time.Hour)
	writeBackupState(t, dir, backupState(func(s *instancebackup.State) {
		s.LastSuccess = backupSuccess(finished)
		s.LastAttempt = backupSuccess(finished)
		s.Completed = []string{"op-success"}
	}))
	before, err := os.ReadFile(filepath.Join(dir, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	card := backupCard(t, InstanceBackupInfo{StateDir: dir})
	wantCard(t, card,
		[]string{`data-backup-state="loaded"`, `<span class="pill pill-ok">recent</span> The last successful backup is within the limit of 8 days.`,
			`id="instance-backup-success">2026-11-09 09:00:00 UTC (6d ago)`, "Snapshot <code>snapshot-0a1b</code>",
			"Stored as <code>gonetik/instances/site/snapshot-0a1b.age</code>, 1 version(s)", "Verified in storage 2026-11-09 08:59:00 UTC; retained until 2027-02-07 09:00:00 UTC",
			"Service paused for 41 s", `<span class="pill pill-ok">succeeded</span> 2026-11-09 09:00:00 UTC`,
			`id="instance-backup-pending">None`, `id="instance-backup-retained">None`, `id="instance-backup-alerts">None recorded`, "Read at 2026-11-15 12:00:00 UTC"},
		[]string{"overdue</span>", "pill-bad", "instance-backup-notice", "instance-backup-prune", "instance-backup-reason"})
	after, err := os.ReadFile(filepath.Join(dir, "state.json"))
	entries, _ := os.ReadDir(dir)
	if err != nil || string(after) != string(before) || len(entries) != 1 {
		t.Fatalf("reading the status changed the state directory: %v, %d entries", err, len(entries))
	}
}

// The marker follows the configured limit, not a built-in one, and turns at
// the limit itself.
func TestInstanceBackupCardOverdueFollowsConfiguredLimit(t *testing.T) {
	for _, tc := range []struct {
		name    string
		age     time.Duration
		limit   time.Duration
		overdue bool
		limitAs string
	}{
		{"default limit, inside", 8*24*time.Hour - time.Second, 0, false, "8 days"},
		{"default limit, exactly at it", 8 * 24 * time.Hour, 0, false, "8 days"},
		{"default limit, past it", 8*24*time.Hour + time.Second, 0, true, "8 days"},
		{"shorter limit makes the same age overdue", 40 * time.Hour, 36 * time.Hour, true, "36 hours"},
		{"same age under the default", 40 * time.Hour, 0, false, "8 days"},
		{"longer limit keeps an old backup current", 20 * 24 * time.Hour, 30 * 24 * time.Hour, false, "30 days"},
		{"one day", 25 * time.Hour, 24 * time.Hour, true, "1 day"},
		{"minutes", 2 * time.Hour, 90 * time.Minute, true, "90 minutes"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := backupDir(t)
			writeBackupState(t, dir, backupState(func(s *instancebackup.State) { s.LastSuccess = backupSuccess(backupNow.Add(-tc.age)) }))
			card := backupCard(t, InstanceBackupInfo{StateDir: dir, MaxAge: tc.limit})
			overdue := `<span class="pill pill-bad">overdue</span> The last successful backup is older than the limit of ` + tc.limitAs + `.`
			recent := `<span class="pill pill-ok">recent</span> The last successful backup is within the limit of ` + tc.limitAs + `.`
			if tc.overdue {
				wantCard(t, card, []string{overdue}, []string{"recent</span>"})
			} else {
				wantCard(t, card, []string{recent}, []string{"overdue</span>"})
			}
		})
	}
}

// A success the coordinator recorded without a finish time cannot prove its age.
func TestInstanceBackupCardSuccessWithoutFinishTimeIsOverdue(t *testing.T) {
	dir := backupDir(t)
	writeBackupState(t, dir, backupState(func(s *instancebackup.State) {
		s.LastSuccess = &instancebackup.Attempt{ID: "op", Operation: "op", Phase: instancebackup.PhaseDone}
	}))
	wantCard(t, backupCard(t, InstanceBackupInfo{StateDir: dir}),
		[]string{`<span class="pill pill-bad">overdue</span>`, `id="instance-backup-success">Finish time not recorded`}, []string{"recent</span>"})
}

// A failed attempt after an older success: the success stays visible with its
// age, and the failure names its phase, reason and next action as text.
func TestInstanceBackupCardShowsFailedAttempt(t *testing.T) {
	dir := backupDir(t)
	writeBackupState(t, dir, backupState(func(s *instancebackup.State) {
		s.LastSuccess = backupSuccess(backupNow.Add(-9 * 24 * time.Hour))
		s.LastAttempt = &instancebackup.Attempt{ID: "op-failed", Operation: "op-failed", Phase: instancebackup.PhasePreflight,
			StartedAt: backupNow.Add(-2 * time.Hour), FinishedAt: backupNow.Add(-2*time.Hour + time.Minute),
			Failure: &instancebackup.Failure{Phase: instancebackup.PhasePreflight, Message: `not enough free space <script>alert("x")</script>`,
				Action: "the service was not stopped; fix the reported cause and run again"}}
	}))
	card := backupCard(t, InstanceBackupInfo{StateDir: dir})
	wantCard(t, card,
		[]string{`<span class="pill pill-bad">overdue</span> The last successful backup is older than the limit of 8 days.`,
			`id="instance-backup-success">2026-11-06 12:00:00 UTC (9d ago)`,
			`<span class="pill pill-bad">failed</span> in phase <strong>preflight</strong>, 2026-11-15 10:01:00 UTC`,
			`id="instance-backup-reason">not enough free space &lt;script&gt;alert(&#34;x&#34;)&lt;/script&gt;</span>`,
			`id="instance-backup-action">the service was not stopped; fix the reported cause and run again</span>`,
			`id="instance-backup-pending">None`},
		[]string{"<script>", "succeeded</span>", "instance-backup-capture"})
}

// When the service did not come back, the restart failure is the one shown
// first; the reason no capture exists stays visible beside it.
func TestInstanceBackupCardShowsWhyNoCaptureWasKept(t *testing.T) {
	dir := backupDir(t)
	down := &instancebackup.Attempt{ID: "op-down", Operation: "op-down", Phase: instancebackup.PhaseRestarting, StartedAt: backupNow.Add(-time.Hour), StopRequested: true,
		Aborted: &instancebackup.Failure{Phase: instancebackup.PhaseCapturing, Message: "the capture ran out of <space>"},
		Failure: &instancebackup.Failure{Phase: instancebackup.PhaseRestarting, Message: "the unit did not start", Action: "start the service by hand"}}
	writeBackupState(t, dir, backupState(func(s *instancebackup.State) { s.Current, s.LastAttempt = down, down }))
	wantCard(t, backupCard(t, InstanceBackupInfo{StateDir: dir}),
		[]string{`<span class="pill pill-bad">failed</span> in phase <strong>restarting</strong>`, `id="instance-backup-reason">the unit did not start</span>`,
			`id="instance-backup-capture">phase capturing, the capture ran out of &lt;space&gt;</span>`}, nil)

	// An abandoned capture is itself the recorded failure and is not said twice.
	abandoned := &instancebackup.Attempt{ID: "op-abandoned", Operation: "op-abandoned", Phase: instancebackup.PhaseCapturing, StartedAt: backupNow.Add(-time.Hour), FinishedAt: backupNow,
		Aborted: &instancebackup.Failure{Phase: instancebackup.PhaseCapturing, Message: "the capture ran out of space"},
		Failure: &instancebackup.Failure{Phase: instancebackup.PhaseCapturing, Message: "the capture ran out of space", Action: "no capture was retained; run the backup again"}}
	writeBackupState(t, dir, backupState(func(s *instancebackup.State) { s.LastAttempt = abandoned }))
	wantCard(t, backupCard(t, InstanceBackupInfo{StateDir: dir}),
		[]string{`id="instance-backup-reason">the capture ran out of space</span>`}, []string{"instance-backup-capture"})
}

// Alerts the coordinator could not deliver are the operator's only sign that
// the next failure may not reach them: each owed notice is named with its time,
// with the recorded reason, and a delivered notice is not shown as owed.
func TestInstanceBackupCardShowsAlertDelivery(t *testing.T) {
	dir := backupDir(t)
	failedAt, recoveredAt := backupNow.Add(-26*time.Hour), backupNow.Add(-2*time.Hour)
	// Channel identifiers carry a digest that means nothing to a reader; they stay out.
	telegram := "telegram:v1:" + strings.Repeat("5e", 32)
	writeBackupState(t, dir, backupState(func(s *instancebackup.State) {
		s.LastSuccess = backupSuccess(recoveredAt)
		s.Alert = &instancebackup.Alert{Condition: instancebackup.AlertOK, Since: recoveredAt, Notified: instancebackup.AlertOverdue, NotifiedAt: backupNow.Add(-72 * time.Hour),
			Error: "delivery failed on: email <b>",
			Pending: []instancebackup.PendingNotice{
				{Kind: instancebackup.AlertFailed, Phase: instancebackup.PhaseUploading, At: failedAt, Delivered: []string{telegram}},
				{Kind: "recovered", At: recoveredAt, Delivered: []string{telegram}},
				{Kind: "later-kind", At: recoveredAt, Delivered: []string{}}}}
	}))
	card := backupCard(t, InstanceBackupInfo{StateDir: dir})
	wantCard(t, card,
		[]string{`id="instance-backup-alerts"><span class="pill pill-bad">3 not delivered</span> backup failed, 2026-11-14 10:00:00 UTC; backup recovered, 2026-11-15 10:00:00 UTC; later-kind, 2026-11-15 10:00:00 UTC`,
			`id="instance-backup-alert-error">delivery failed on: email &lt;b&gt;</span>`, `href="/ui/admin?tab=notifications"`,
			"Last notice every channel accepted: backup overdue, 2026-11-12 12:00:00 UTC"},
		[]string{"Nothing is waiting to be delivered", "telegram:v1", strings.Repeat("5e", 32), "<b>"})

	// Everything delivered: the last notice is named and nothing is owed.
	writeBackupState(t, dir, backupState(func(s *instancebackup.State) {
		s.LastSuccess = backupSuccess(recoveredAt)
		s.Alert = &instancebackup.Alert{Condition: instancebackup.AlertOK, Since: recoveredAt, Notified: instancebackup.AlertOK, NotifiedAt: recoveredAt, Pending: []instancebackup.PendingNotice{}}
	}))
	wantCard(t, backupCard(t, InstanceBackupInfo{StateDir: dir}),
		[]string{`id="instance-backup-alerts">Nothing is waiting to be delivered.`, "Last notice every channel accepted: backup recovered, 2026-11-15 10:00:00 UTC"},
		[]string{"not delivered", "instance-backup-alert-error"})

	// A coordinator that has never had anything to announce records ok without a time.
	writeBackupState(t, dir, backupState(func(s *instancebackup.State) {
		s.LastSuccess = backupSuccess(recoveredAt)
		s.Alert = &instancebackup.Alert{Condition: instancebackup.AlertOK, Notified: instancebackup.AlertOK, Pending: []instancebackup.PendingNotice{}}
	}))
	wantCard(t, backupCard(t, InstanceBackupInfo{StateDir: dir}),
		[]string{`id="instance-backup-alerts">Nothing is waiting to be delivered.`}, []string{"not delivered", "Last notice every channel accepted"})
}

// A state file the coordinator wrote before it recorded alerts is still shown.
func TestInstanceBackupCardReadsStateFromBeforeAlerts(t *testing.T) {
	dir := backupDir(t)
	writeBackupState(t, dir, backupState(func(s *instancebackup.State) {
		s.Version = 1
		s.LastSuccess = backupSuccess(backupNow.Add(-time.Hour))
	}))
	wantCard(t, backupCard(t, InstanceBackupInfo{StateDir: dir}),
		[]string{`data-backup-state="loaded"`, `<span class="pill pill-ok">recent</span>`, `id="instance-backup-alerts">None recorded`}, []string{"status unknown"})
}

// A captured run that failed to upload stays current: it is shown as
// unfinished next to the failure that explains it, with the captures the
// coordinator kept after earlier failures.
func TestInstanceBackupCardShowsPendingRunAndRetainedCaptures(t *testing.T) {
	dir := backupDir(t)
	pending := &instancebackup.Attempt{ID: "op-pending", Operation: "op-pending", Phase: instancebackup.PhaseUploading,
		StartedAt: backupNow.Add(-30 * time.Minute), StopRequested: true, Restarted: true, SnapshotID: "snapshot-9f",
		Failure: &instancebackup.Failure{Phase: instancebackup.PhaseUploading, Message: "the object store refused the upload",
			Action: "the captured operation is retained; the next backup run retries it before taking a new capture"}}
	writeBackupState(t, dir, backupState(func(s *instancebackup.State) {
		s.LastSuccess = backupSuccess(backupNow.Add(-24 * time.Hour))
		s.Current, s.LastAttempt = pending, pending
		s.RetainedFailed = []string{"0123456789abcdef0123456789abcdef", "fedcba9876543210fedcba9876543210"}
		s.PruneError = "cannot remove the local archive of op-old: permission denied"
	}))
	card := backupCard(t, InstanceBackupInfo{StateDir: dir})
	wantCard(t, card,
		[]string{`<span class="pill pill-ok">recent</span>`,
			`id="instance-backup-pending"><span class="pill pill-busy">pending</span> in phase <strong>uploading</strong>, started 2026-11-15 11:30:00 UTC`,
			"It stopped in phase uploading. The next run of the coordinator finishes it before taking a new capture.",
			`<span class="pill pill-bad">failed</span> in phase <strong>uploading</strong>, started 2026-11-15 11:30:00 UTC`,
			`id="instance-backup-reason">the object store refused the upload</span>`,
			`id="instance-backup-action">the captured operation is retained; the next backup run retries it before taking a new capture</span>`,
			`<span class="pill pill-busy">2 retained</span> on the host for inspection: <code>0123456789abcdef0123456789abcdef</code>, <code>fedcba9876543210fedcba9876543210</code>`,
			"They can hold plaintext.",
			`id="instance-backup-prune"><span class="pill pill-busy">incomplete</span> cannot remove the local archive of op-old: permission denied`},
		[]string{`id="instance-backup-pending">None`, `id="instance-backup-retained">None`})

	// A run without a recorded failure is in progress or was interrupted.
	writeBackupState(t, dir, backupState(func(s *instancebackup.State) {
		s.Current = &instancebackup.Attempt{ID: "op-running", Operation: "op-running", Phase: instancebackup.PhaseSealing, StartedAt: backupNow.Add(-5 * time.Minute)}
	}))
	card = backupCard(t, InstanceBackupInfo{StateDir: dir})
	wantCard(t, card,
		[]string{`data-backup-state="loaded"`, `<span class="pill pill-busy">pending</span> in phase <strong>sealing</strong>, started 2026-11-15 11:55:00 UTC`,
			"It is running now, or it was interrupted and the next run of the coordinator finishes it.",
			`<span class="pill pill-bad">overdue</span> No successful backup is recorded`, `id="instance-backup-attempt">None recorded`},
		[]string{"It stopped in phase", "instance-backup-notice"})
}

// The card is part of an admin-only page and offers no action of its own.
func TestInstanceBackupCardIsReadOnlyAndAdminOnly(t *testing.T) {
	dir := backupDir(t)
	writeBackupState(t, dir, backupState(func(s *instancebackup.State) { s.LastSuccess = backupSuccess(backupNow.Add(-time.Hour)) }))
	card := backupCard(t, InstanceBackupInfo{StateDir: dir})
	wantCard(t, card, []string{`id="instance-backup-refresh" href="/ui/admin?tab=instance"`}, []string{"<form", "<button", "hx-post", "<input"})

	_, st := testUI(t)
	root := chi.NewRouter()
	root.Mount("/ui", Handler(Config{Store: st, Sessions: readSessions{}, Logger: slog.New(slog.DiscardHandler), InstanceBackup: InstanceBackupInfo{StateDir: dir}}))
	w := httptest.NewRecorder()
	root.ServeHTTP(w, httptest.NewRequest("GET", "/ui/admin?tab=instance", nil))
	if w.Code != http.StatusForbidden || strings.Contains(w.Body.String(), "snapshot-0a1b") {
		t.Fatalf("a read-only session got the backup status: %d", w.Code)
	}
}
