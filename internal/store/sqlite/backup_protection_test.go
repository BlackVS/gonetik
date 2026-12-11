package sqlite

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/retention"
)

func TestBackupProtectionAndRetention(t *testing.T) {
	for _, kind := range []retention.Kind{retention.Text, retention.Binary} {
		t.Run(string(kind), func(t *testing.T) {
			s := openTest(t)
			ctx := context.Background()
			dev, err := s.CreateDevice(ctx, domain.Device{Name: "fixture", Address: "x"})
			if err != nil {
				t.Fatal(err)
			}
			var ids []int64
			for i := 0; i < 3; i++ {
				var id int64
				at := time.Now().AddDate(-1, 0, i)
				if kind == retention.Text {
					id, err = s.InsertSnapshot(ctx, domain.ConfigSnapshot{DeviceID: dev, TakenAt: at, Protected: i == 2}, []byte{1}, []byte{2})
				} else {
					id, err = s.InsertBinaryBackup(ctx, domain.BinaryBackup{DeviceID: dev, TakenAt: at, BlobID: fmt.Sprint(i), Protected: i == 2}, "", nil)
				}
				if err != nil {
					t.Fatal(err)
				}
				ids = append(ids, id)
				table := "config_snapshots"
				if kind == retention.Binary {
					table = "binary_backups"
				}
				if _, err = s.db.Exec(`UPDATE `+table+` SET taken_at=? WHERE id=?`, at.UTC().Format(time.RFC3339), id); err != nil {
					t.Fatal(err)
				}
			}
			preview, err := s.PreviewRetention(ctx, retention.Policy{KeepLast: 1, Timezone: "UTC"})
			if err != nil {
				t.Fatal(err)
			}
			for _, d := range preview {
				if d.Keep != (d.Artifact.ID != ids[0]) {
					t.Fatalf("preview: %+v", preview)
				}
			}
			if kind == retention.Text {
				_, err = s.PruneSnapshots(ctx, time.Now(), time.Now())
			} else {
				_, err = s.PruneBinaryBackups(ctx, time.Now(), 1)
			}
			if err != nil {
				t.Fatal(err)
			}
			for _, id := range ids[1:] {
				if _, err = s.BackupForDeletion(ctx, dev, id, kind); err != nil {
					t.Fatal(err)
				}
			}
			id := ids[2]
			identity := deletionIdentity(t, s, dev, id, kind)
			if _, err = s.DeleteBackupArtifact(ctx, dev, id, kind, identity, "admin"); !errors.Is(err, ErrBackupProtected) {
				t.Fatalf("protected deletion: %v", err)
			}
			if _, err = s.db.Exec(`CREATE TRIGGER reject_protection_audit BEFORE INSERT ON audit_log WHEN NEW.action='backup.protection' BEGIN SELECT RAISE(ABORT,'fixture'); END`); err != nil {
				t.Fatal(err)
			}
			if err = s.SetBackupProtection(ctx, dev, id, kind, identity, false, "admin"); err == nil {
				t.Fatal("audit failure accepted")
			}
			meta, err := s.BackupForDeletion(ctx, dev, id, kind)
			if err != nil || !meta.Protected {
				t.Fatalf("rollback: %+v %v", meta, err)
			}
			if _, err = s.db.Exec(`DROP TRIGGER reject_protection_audit`); err != nil {
				t.Fatal(err)
			}
			if err = s.SetBackupProtection(ctx, dev, id, kind, identity, false, "admin"); err != nil {
				t.Fatal(err)
			}
			if err = s.SetBackupProtection(ctx, dev, id, kind, identity, true, "admin"); !errors.Is(err, ErrBackupChanged) {
				t.Fatalf("stale toggle: %v", err)
			}
			if _, err = s.DeleteBackupArtifact(ctx, dev, id, kind, deletionIdentity(t, s, dev, id, kind), "admin"); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestCalendarPruneKeepsProtectedArtifacts(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	first := calendarFixture(t, s)
	for _, kind := range []retention.Kind{retention.Text, retention.Binary} {
		id := first
		if kind == retention.Binary {
			id = 1
		}
		if err := s.SetBackupProtection(ctx, 1, id, kind, deletionIdentity(t, s, 1, id, kind), true, "admin"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.PruneCalendarRetention(ctx, 1); err != nil {
		t.Fatal(err)
	}
	for _, kind := range []retention.Kind{retention.Text, retention.Binary} {
		id := first
		if kind == retention.Binary {
			id = 1
		}
		meta, err := s.BackupForDeletion(ctx, 1, id, kind)
		if err != nil || !meta.Protected {
			t.Fatalf("pruned protected %s: %+v %v", kind, meta, err)
		}
	}
}

func TestProtectedQueueSurvivesRequeue(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	dev, err := s.CreateDevice(ctx, domain.Device{Name: "fixture", Address: "x"})
	if err != nil {
		t.Fatal(err)
	}
	for _, kind := range []domain.JobKind{domain.JobConfigBackup, domain.JobBinaryBackup} {
		id, added, err := s.EnqueueProtectedBackup(ctx, kind, dev)
		if err != nil || !added {
			t.Fatalf("enqueue: %v %v", added, err)
		}
		duplicate, added, err := s.EnqueueProtectedBackup(ctx, kind, dev)
		if err != nil || added || duplicate != id {
			t.Fatalf("dedup: %d %v %v", duplicate, added, err)
		}
		ordinary, added, err := s.EnqueueRun(ctx, kind, dev, 0)
		if err != nil || !added || ordinary == id {
			t.Fatalf("ordinary: %d %v %v", ordinary, added, err)
		}
		if _, err = s.MarkRunning(ctx, id); err != nil {
			t.Fatal(err)
		}
		if _, err = s.RequeueStale(ctx); err != nil {
			t.Fatal(err)
		}
		run, err := s.RunByID(ctx, id)
		if err != nil || !run.ProtectBackup || run.DefinitionID != 0 || run.State != domain.JobQueued {
			t.Fatalf("requeued: %+v %v", run, err)
		}
	}
}
