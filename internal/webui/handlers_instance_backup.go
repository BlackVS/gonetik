package webui

import (
	"fmt"
	"os"
	"time"

	"github.com/BlackVS/gonetik/internal/config"
	"github.com/BlackVS/gonetik/internal/instancebackup"
)

// InstanceBackupInfo is where the UI reads the whole-service backup's status
// and how old a success may be. The UI never writes under StateDir.
type InstanceBackupInfo struct {
	StateDir string        // empty: no status is shown
	MaxAge   time.Duration // zero or less: config.DefaultInstanceBackupMaxAge
}

// Kinds of the backup card. Only loaded and empty carry state.
const (
	backupUnconfigured = "unconfigured"
	backupMissing      = "missing"
	backupUnreadable   = "unreadable"
	backupInvalid      = "invalid"
	backupNewer        = "newer"
	backupEmpty        = "empty"
	backupLoaded       = "loaded"
)

// instanceBackupData is the card in display form. It holds no path: the state
// directory is host configuration and stays out of the page.
type instanceBackupData struct {
	Kind    string
	Overdue bool
	Limit   string
	ReadAt  string

	Success    *backupRun
	SuccessAge string
	Attempt    *backupRun
	Pending    *backupRun
	Retained   []string
	PruneError string
	Alert      *backupAlert
}

// backupAlert is what the coordinator still owes the operator. Owed are the
// notices some channel has not accepted, oldest first.
type backupAlert struct {
	Owed             []backupNotice
	Error            string
	Last, LastSentAt string
}

type backupNotice struct{ What, At string }

type backupRun struct {
	Phase             string
	Started, Finished string
	Failed            bool
	FailedPhase       string
	Reason, Action    string
	// Capture is why no usable capture exists, when the failure shown is a later one.
	CapturePhase, Capture string
	Snapshot, Key         string
	Versions              int
	Verified, Retain      string
	Pause                 string
}

const backupTime = "2006-01-02 15:04:05 UTC"

func backupStamp(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(backupTime)
}

func backupRunView(a *instancebackup.Attempt) *backupRun {
	if a == nil {
		return nil
	}
	v := &backupRun{Phase: a.Phase, Started: backupStamp(a.StartedAt), Finished: backupStamp(a.FinishedAt), Snapshot: a.SnapshotID}
	if a.PauseSeconds > 0 {
		v.Pause = fmt.Sprintf("%.0f s", a.PauseSeconds)
	}
	if a.Remote != nil {
		v.Key, v.Versions = a.Remote.Key, len(a.Remote.Versions)
		v.Verified, v.Retain = backupStamp(a.Remote.VerifiedAt), backupStamp(a.Remote.RetainUntil)
	}
	if a.Failure != nil {
		v.Failed, v.FailedPhase, v.Reason, v.Action = true, a.Failure.Phase, a.Failure.Message, a.Failure.Action
		if b := a.Aborted; b != nil && (b.Phase != a.Failure.Phase || b.Message != a.Failure.Message) {
			v.CapturePhase, v.Capture = b.Phase, b.Message
		}
	}
	return v
}

// backupNoticeName words a notice kind or an announced condition. A kind this
// release does not know is shown as recorded.
func backupNoticeName(kind string) string {
	switch kind {
	case instancebackup.AlertFailed:
		return "backup failed"
	case instancebackup.AlertOverdue:
		return "backup overdue"
	case instancebackup.AlertServiceDown:
		return "service not restarted"
	case instancebackup.AlertOK, "recovered":
		return "backup recovered"
	}
	return kind
}

func backupAlertView(a *instancebackup.Alert) *backupAlert {
	if a == nil {
		return nil
	}
	v := &backupAlert{Error: a.Error}
	for _, notice := range a.Pending {
		v.Owed = append(v.Owed, backupNotice{What: backupNoticeName(notice.Kind), At: backupStamp(notice.At)})
	}
	// Before the first notice the record says ok without a time: nothing was sent.
	if !a.NotifiedAt.IsZero() {
		v.Last, v.LastSentAt = backupNoticeName(a.Notified), backupStamp(a.NotifiedAt)
	}
	return v
}

// backupLimit words the age limit in the largest unit that divides it.
func backupLimit(d time.Duration) string {
	unit, name := time.Minute, "minute"
	switch {
	case d%(24*time.Hour) == 0:
		unit, name = 24*time.Hour, "day"
	case d%time.Hour == 0:
		unit, name = time.Hour, "hour"
	case d%time.Minute != 0:
		return d.String()
	}
	if n := int64(d / unit); n != 1 {
		return fmt.Sprintf("%d %ss", n, name)
	}
	return "1 " + name
}

// instanceBackup reads the coordinator's state for the Instance page. Every
// failure becomes a kind the page explains; none of them fails the page.
func (u *ui) instanceBackup() instanceBackupData {
	now := time.Now()
	if u.Now != nil {
		now = u.Now()
	}
	limit := u.InstanceBackup.MaxAge
	if limit <= 0 {
		limit = config.DefaultInstanceBackupMaxAge
	}
	d := instanceBackupData{Kind: backupUnconfigured, Limit: backupLimit(limit), ReadAt: backupStamp(now)}
	dir := u.InstanceBackup.StateDir
	if dir == "" {
		return d
	}
	// A missing state file is an empty state, so a mistyped directory would read
	// as "no backup has run". Tell the two apart first.
	info, err := os.Stat(dir)
	switch {
	case err != nil && !os.IsNotExist(err):
		d.Kind = backupUnreadable
		return d
	case err != nil || !info.IsDir():
		d.Kind = backupMissing
		return d
	}
	state, problem := instancebackup.Inspect(dir)
	switch problem {
	case instancebackup.ProblemNone:
	case instancebackup.ProblemUnreadable:
		d.Kind = backupUnreadable
		return d
	case instancebackup.ProblemNewer:
		d.Kind = backupNewer
		return d
	default:
		d.Kind = backupInvalid
		return d
	}
	d.Kind = backupLoaded
	if state.LastSuccess == nil && state.LastAttempt == nil && state.Current == nil {
		d.Kind = backupEmpty
	}
	d.Success, d.Attempt, d.Pending = backupRunView(state.LastSuccess), backupRunView(state.LastAttempt), backupRunView(state.Current)
	d.Retained, d.PruneError, d.Alert = state.RetainedFailed, state.PruneError, backupAlertView(state.Alert)
	// No success, or one without a finish time, is overdue: the limit is a promise
	// about a backup that exists.
	d.Overdue = true
	if s := state.LastSuccess; s != nil && !s.FinishedAt.IsZero() {
		d.SuccessAge = sinceAt(now, s.FinishedAt)
		d.Overdue = now.Sub(s.FinishedAt) > limit
	}
	return d
}
