package instancebackup

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeState(t *testing.T, content string) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, stateName), []byte(content), 0640); err != nil {
		t.Fatal(err)
	}
	return dir
}

func versioned(version int, extra string) string {
	return fmt.Sprintf(`{"format":%q,"version":%d,"completed_operations":[],"retained_failed_operations":[]%s}`, stateFormat, version, extra)
}

func TestInspectNamesTheProblem(t *testing.T) {
	// A directory in the file's place opens and then fails to read on every platform.
	unreadable := t.TempDir()
	if err := os.Mkdir(filepath.Join(unreadable, stateName), 0750); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		dir  string
		want Problem
	}{
		{"missing file", t.TempDir(), ProblemNone},
		{"missing directory", filepath.Join(t.TempDir(), "absent"), ProblemNone},
		{"unreadable", unreadable, ProblemUnreadable},
		{"not JSON", writeState(t, "not a state file"), ProblemInvalid},
		{"truncated", writeState(t, versioned(1, "")[:40]), ProblemInvalid},
		{"another format", writeState(t, `{"format":"something-else","version":9}`), ProblemInvalid},
		{"unknown field in a known version", writeState(t, versioned(stateVersion, `,"surprise":true`)), ProblemInvalid},
		{"too large", writeState(t, versioned(stateVersion+1, `,"prune_error":"`+strings.Repeat("x", stateLimit)+`"`)), ProblemInvalid},
		{"older than any release", writeState(t, versioned(0, "")), ProblemInvalid},
		{"previous version", writeState(t, versioned(1, "")), ProblemNone},
		{"newer version", writeState(t, versioned(stateVersion+1, "")), ProblemNewer},
		// What Load itself reports for this file is "not a valid state file".
		{"newer version with a field this release does not know", writeState(t, versioned(stateVersion+1, `,"added_later":{"condition":"ok"}`)), ProblemNewer},
	} {
		t.Run(tc.name, func(t *testing.T) {
			state, problem := Inspect(tc.dir)
			if problem != tc.want {
				t.Fatalf("problem %q, want %q", problem, tc.want)
			}
			if state.Current != nil || state.LastAttempt != nil || state.LastSuccess != nil || len(state.Completed) != 0 || len(state.RetainedFailed) != 0 {
				t.Fatalf("a refused or missing file produced content: %+v", state)
			}
		})
	}
}

func TestInspectReturnsWhatLoadReads(t *testing.T) {
	dir := t.TempDir()
	finished := time.Date(2026, 11, 8, 4, 31, 0, 0, time.UTC)
	done := &Attempt{ID: "a1", Operation: "a1", Phase: PhaseDone, FinishedAt: finished}
	owed := PendingNotice{Kind: AlertFailed, Phase: PhaseUploading, At: finished, Delivered: []string{"webhook"}}
	want := State{Format: stateFormat, Version: stateVersion, LastAttempt: done, LastSuccess: done, Completed: []string{"a1"}, RetainedFailed: []string{"f1"},
		Alert: &Alert{Condition: AlertFailed, Notified: AlertOK, Error: "delivery failed on: email", Pending: []PendingNotice{owed}}}
	if err := save(dir, want); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(filepath.Join(dir, stateName))
	if err != nil {
		t.Fatal(err)
	}
	state, problem := Inspect(dir)
	if problem != ProblemNone || state.LastSuccess == nil || !state.LastSuccess.FinishedAt.Equal(finished) || len(state.RetainedFailed) != 1 ||
		state.Alert == nil || len(state.Alert.Pending) != 1 || state.Alert.Pending[0].Kind != AlertFailed {
		t.Fatalf("state %+v problem %q", state, problem)
	}
	after, err := os.ReadFile(filepath.Join(dir, stateName))
	entries, _ := os.ReadDir(dir)
	if err != nil || string(after) != string(before) || len(entries) != 1 {
		t.Fatalf("inspection changed the state directory: %v, %d entries", err, len(entries))
	}
}
