package jobs

import (
	"context"
	"database/sql"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"testing"

	"github.com/BlackVS/gonetik/internal/blob"
	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/retention"
	"github.com/BlackVS/gonetik/internal/secret"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
)

func TestScheduledRetentionSelection(t *testing.T) {
	for _, mode := range []string{"draft", "calendar", "calendar_no_blob", "invalid", "legacy"} {
		t.Run(mode, func(t *testing.T) {
			ctx := context.Background()
			root := t.TempDir()
			dbPath := filepath.Join(root, "retention.db")
			st, err := sqlite.Open(dbPath)
			if err != nil {
				t.Fatal(err)
			}
			defer st.Close()
			raw, err := sql.Open("sqlite", dbPath)
			if err != nil {
				t.Fatal(err)
			}
			defer raw.Close()
			box, err := secret.New(make([]byte, 32))
			if err != nil {
				t.Fatal(err)
			}
			files := filepath.Join(root, "blobs")
			bs, err := blob.New(files, box)
			if err != nil {
				t.Fatal(err)
			}
			e := &Engine{Store: st, Blob: bs, Logger: slog.New(slog.DiscardHandler), Retention: Retention{UnchangedDays: 100000, ChangedDays: 100000, BinaryDays: 0, AuditDays: 30}}
			dev, err := st.CreateDevice(ctx, domain.Device{Name: "fixture", Address: "unused"})
			if err != nil {
				t.Fatal(err)
			}
			var firstPath string
			for i := 0; i < 3; i++ {
				if _, err := st.InsertSnapshot(ctx, domain.ConfigSnapshot{DeviceID: dev}, []byte("raw"), []byte("canon")); err != nil {
					t.Fatal(err)
				}
				id := fmt.Sprintf("%032x", i)
				if _, err := st.InsertBinaryBackup(ctx, domain.BinaryBackup{DeviceID: dev, BlobID: id}, "ref", []byte("sealed")); err != nil {
					t.Fatal(err)
				}
				path := filepath.Join(files, id[:2], id+".age")
				if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte("fixture"), 0600); err != nil {
					t.Fatal(err)
				}
				if i == 0 {
					firstPath = path
				}
			}
			if _, err := raw.Exec(`UPDATE config_snapshots SET taken_at='2020-01-01T00:00:00Z'; UPDATE binary_backups SET taken_at='2020-01-01T00:00:00Z'`); err != nil {
				t.Fatal(err)
			}
			if _, err := st.SaveRetentionDraft(ctx, retention.Policy{KeepLast: 1, Timezone: "UTC"}, 0, "operator"); err != nil {
				t.Fatal(err)
			}
			if mode != "draft" {
				if _, err := st.SelectRetentionDraft(ctx, 1, 0, "operator"); err != nil {
					t.Fatal(err)
				}
			}
			if mode == "calendar_no_blob" {
				e.Blob = nil
			}
			if mode == "invalid" {
				if _, err := raw.Exec(`UPDATE retention_selection SET timezone='Local'`); err != nil {
					t.Fatal(err)
				}
			}
			if mode == "legacy" {
				if _, err := st.SelectLegacyRetention(ctx, 1, "operator"); err != nil {
					t.Fatal(err)
				}
				e.Retention.UnchangedDays = 1
				e.Retention.ChangedDays = 1
				// Binary retention remains disabled despite the saved calendar draft.
			}
			// Audit retention remains separate from backup policy selection.
			if err := st.AppendAudit(ctx, domain.AuditEntry{Actor: "fixture", Action: "old"}); err != nil {
				t.Fatal(err)
			}
			if _, err := raw.Exec(`UPDATE audit_log SET at='2020-01-01T00:00:00Z' WHERE action='old'`); err != nil {
				t.Fatal(err)
			}
			e.prune(ctx)
			wantText, wantBinary := 3, 3
			if mode == "calendar" || mode == "calendar_no_blob" {
				wantText, wantBinary = 1, 1
			}
			if mode == "legacy" {
				wantText = 1
			}
			sn, err := st.ListSnapshots(ctx, dev, 100)
			if err != nil || len(sn) != wantText {
				t.Fatalf("text %d want %d: %v", len(sn), wantText, err)
			}
			bb, err := st.ListBinaryBackups(ctx, dev, 100)
			if err != nil || len(bb) != wantBinary {
				t.Fatalf("binary %d want %d: %v", len(bb), wantBinary, err)
			}
			_, err = os.Stat(firstPath)
			if mode == "calendar" {
				if !os.IsNotExist(err) {
					t.Fatalf("calendar file not deleted: %v", err)
				}
			} else if err != nil {
				t.Fatal(err)
			}
			if mode == "calendar_no_blob" {
				pending, err := st.PendingBlobDeletions(ctx, "")
				if err != nil || len(pending) != 2 {
					t.Fatalf("pending %v %v", pending, err)
				}
				e.Blob = bs
				e.prune(ctx) // No new victims; drain queued files with BinaryDays zero.
				if _, err := os.Stat(firstPath); !os.IsNotExist(err) {
					t.Fatalf("retry: %v", err)
				}
			}
			audits, err := st.ListAudit(ctx, sqlite.AuditFilter{Action: "old"})
			if err != nil {
				t.Fatal(err)
			}
			wantAudit := 0
			if mode == "invalid" {
				wantAudit = 1
			}
			if len(audits) != wantAudit {
				t.Fatalf("audit count %d want %d", len(audits), wantAudit)
			}
		})
	}
}
