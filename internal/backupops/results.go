package backupops

import "fmt"

type BackupResult struct {
	Changed          bool
	First            bool  // no retained baseline for this export mode
	SnapshotID       int64 // 0 when the existing capture was checked without storing another
	Diff             string
	ConfigCheckError string // A stored backup remains successful if its derived check fails.
}

func (r BackupResult) Summary() string {
	switch {
	case r.First:
		return fmt.Sprintf("first snapshot stored (id %d)", r.SnapshotID)
	case r.Changed:
		return fmt.Sprintf("configuration CHANGED, snapshot %d stored", r.SnapshotID)
	case r.SnapshotID != 0:
		return fmt.Sprintf("configuration unchanged, snapshot %d stored", r.SnapshotID)
	default:
		return "unchanged"
	}
}

type BinaryBackupResult struct {
	BackupID  int64
	SHA256    string
	SizeBytes int64
}

type RestoreResult struct {
	PreBackupID  int64  // safety backup taken before the restore
	RestoredFrom int64  // the binary backup id that was loaded
	Version      string // device version after it came back
}
