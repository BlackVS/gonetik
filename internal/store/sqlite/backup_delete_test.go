package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"testing"

	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/retention"
)

func TestDeleteBackupArtifactProtectionAndAudit(t *testing.T) {
	for _, kind := range []retention.Kind{retention.Text, retention.Binary} {
		t.Run(string(kind), func(t *testing.T) {
			s := openTest(t)
			ctx := context.Background()
			dev, err := s.CreateDevice(ctx, domain.Device{Name: "router", Address: "fixture"})
			if err != nil {
				t.Fatal(err)
			}
			other, err := s.CreateDevice(ctx, domain.Device{Name: "other", Address: "fixture"})
			if err != nil {
				t.Fatal(err)
			}
			var id, snap, bin int64
			if kind == retention.Text {
				id, err = s.InsertSnapshot(ctx, domain.ConfigSnapshot{DeviceID: dev}, []byte{1}, []byte{2})
				snap = id
			} else {
				id, err = s.InsertBinaryBackup(ctx, domain.BinaryBackup{DeviceID: dev, BlobID: "fixture"}, "", nil)
				bin = id
			}
			if err != nil {
				t.Fatal(err)
			}
			original := deletionIdentity(t, s, dev, id, kind)
			update := `UPDATE config_snapshots SET canon_sha256='replacement' WHERE id=?`
			if kind == retention.Binary {
				update = `UPDATE binary_backups SET blob_id='replacement' WHERE id=?`
			}
			if _, err = s.db.Exec(update, id); err != nil {
				t.Fatal(err)
			}
			if _, err = s.DeleteBackupArtifact(ctx, dev, id, kind, original, "admin"); !errors.Is(err, ErrBackupChanged) {
				t.Fatalf("stale confirmation: %v", err)
			}
			if kind == retention.Binary {
				if _, err = s.db.Exec(`UPDATE binary_backups SET blob_id='fixture' WHERE id=?`, id); err != nil {
					t.Fatal(err)
				}
			}
			if _, err = s.DeleteBackupArtifact(ctx, other, id, kind, deletionIdentity(t, s, dev, id, kind), "admin"); !errors.Is(err, sql.ErrNoRows) {
				t.Fatalf("cross-device: %v", err)
			}
			plan, err := s.CreateChangePlan(ctx, domain.ChangePlan{Title: "recovery", Script: "fixture"}, []int64{dev})
			if err != nil {
				t.Fatal(err)
			}
			if err = s.SetChangePlanDeviceResult(ctx, plan, dev, domain.ChangeDevApplied, snap, bin, "", ""); err != nil {
				t.Fatal(err)
			}
			if _, err = s.DeleteBackupArtifact(ctx, dev, id, kind, deletionIdentity(t, s, dev, id, kind), "admin"); !errors.Is(err, ErrBackupReferenced) {
				t.Fatalf("reference: %v", err)
			}
			if err = s.SetChangePlanDeviceResult(ctx, plan, dev, domain.ChangeDevApplied, 0, 0, "", ""); err != nil {
				t.Fatal(err)
			}
			if _, err = s.db.Exec(`CREATE TRIGGER reject_delete_audit BEFORE INSERT ON audit_log WHEN NEW.action='backup.delete' BEGIN SELECT RAISE(ABORT,'fixture'); END`); err != nil {
				t.Fatal(err)
			}
			if _, err = s.DeleteBackupArtifact(ctx, dev, id, kind, deletionIdentity(t, s, dev, id, kind), "admin"); err == nil {
				t.Fatal("audit failure accepted")
			}
			pending, err := s.PendingBlobDeletions(ctx, "")
			if err != nil || len(pending) != 0 {
				t.Fatal("failed deletion committed cleanup")
			}
			if _, err = s.db.Exec(`DROP TRIGGER reject_delete_audit`); err != nil {
				t.Fatal(err)
			}
			blob, err := s.DeleteBackupArtifact(ctx, dev, id, kind, deletionIdentity(t, s, dev, id, kind), "admin")
			if err != nil {
				t.Fatal(err)
			}
			if (kind == retention.Binary) != (blob == "fixture") {
				t.Fatalf("wrong cleanup: %q", blob)
			}
			if _, err = s.DeleteBackupArtifact(ctx, dev, id, kind, deletionIdentity(t, s, dev, id, kind), "admin"); !errors.Is(err, sql.ErrNoRows) {
				t.Fatalf("second deletion: %v", err)
			}
			var audits int
			if err = s.db.QueryRow(`SELECT count(*) FROM audit_log WHERE action='backup.delete'`).Scan(&audits); err != nil || audits != 1 {
				t.Fatalf("audit count=%d %v", audits, err)
			}
			pending, err = s.PendingBlobDeletions(ctx, "")
			if err != nil {
				t.Fatal(err)
			}
			if kind == retention.Binary && (len(pending) != 1 || pending[0] != "fixture") {
				t.Fatalf("cleanup missing: %v", pending)
			}
		})
	}
}

func deletionIdentity(t *testing.T, s *Store, device, id int64, kind retention.Kind) string {
	t.Helper()
	info, err := s.BackupForDeletion(context.Background(), device, id, kind)
	if errors.Is(err, sql.ErrNoRows) {
		return "already deleted"
	}
	if err != nil {
		t.Fatal(err)
	}
	return info.Identity
}
