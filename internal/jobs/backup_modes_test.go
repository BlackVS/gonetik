package jobs

import (
	"context"
	"database/sql"
	"fmt"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
)

func TestBackupModeBaselines(t *testing.T) {
	for _, identical := range []bool{true, false} {
		for _, firstSensitive := range []bool{false, true} {
			t.Run(fmt.Sprintf("identical=%t/sensitive-first=%t", identical, firstSensitive), func(t *testing.T) {
				ctx := context.Background()
				path := filepath.Join(t.TempDir(), "modes.db")
				st, err := sqlite.Open(path)
				if err != nil {
					t.Fatal(err)
				}
				defer st.Close()
				db, err := sql.Open("sqlite", path)
				if err != nil {
					t.Fatal(err)
				}
				defer db.Close()
				fs := &fakeSession{version: "7.23.1"}
				notifications := &captureNotify{}
				e := New(st, &fakeDialer{session: fs}, notifications, slog.New(slog.DiscardHandler), 1)
				id, err := st.CreateDevice(ctx, domain.Device{Name: "fixture", Address: "x"})
				if err != nil {
					t.Fatal(err)
				}
				dev, err := st.GetDevice(ctx, id)
				if err != nil {
					t.Fatal(err)
				}
				bodies := map[bool]string{false: exportV1, true: exportV1}
				if !identical {
					bodies[true] += "/ppp secret\nadd name=fixture password=fixture-secret\n"
				}
				run := func(sensitive bool) BackupResult {
					t.Helper()
					fs.export = bodies[sensitive]
					res, err := e.BackupDevice(ctx, dev, sensitive, domain.ReasonManual, 0)
					if err != nil {
						t.Fatal(err)
					}
					return res
				}
				ids := map[bool]int64{}
				for _, mode := range []bool{firstSensitive, !firstSensitive} {
					res := run(mode)
					if !res.First || res.Changed || res.Diff != "" || res.SnapshotID == 0 {
						t.Fatalf("first export in mode %t used another mode's baseline: %+v", mode, res)
					}
					ids[mode] = res.SnapshotID
				}
				old := time.Now().UTC().Add(-8 * 24 * time.Hour).Truncate(time.Second)
				for _, mode := range []bool{firstSensitive, !firstSensitive} {
					if _, err := db.Exec(`UPDATE config_snapshots SET taken_at = ?, checked_at = ?`, old.Format(time.RFC3339), old.Format(time.RFC3339)); err != nil {
						t.Fatal(err)
					}
					before := time.Now().UTC().Truncate(time.Second)
					res := run(mode)
					if res.First || res.Changed || res.SnapshotID != 0 || res.Diff != "" {
						t.Fatalf("unchanged mode %t: %+v", mode, res)
					}
					for _, checkedMode := range []bool{false, true} {
						snap, err := st.GetSnapshotMeta(ctx, ids[checkedMode])
						if err != nil {
							t.Fatal(err)
						}
						if snap.Sensitive != checkedMode || !snap.TakenAt.Equal(old) {
							t.Fatalf("metadata changed: %+v", snap)
						}
						if checkedMode == mode && snap.CheckedAt.Before(before) {
							t.Fatalf("own check not refreshed: %+v", snap)
						}
						if checkedMode != mode && !snap.CheckedAt.Equal(old) {
							t.Fatalf("other mode refreshed: %+v", snap)
						}
					}
				}
				snaps, err := st.ListSnapshots(ctx, id, 0)
				if err != nil || len(snaps) != 2 {
					t.Fatalf("mode deduplication: %d snapshots, %v", len(snaps), err)
				}
				if len(notifications.events) != 0 {
					t.Fatalf("cross-mode change notification: %+v", notifications.events)
				}
				// A real plain-text change must compare with its own older revision,
				// even when the latest overall revision includes sensitive content.
				// Retention must preserve both baselines even when both have expired.
				cutoff := time.Now().Add(24 * time.Hour)
				if _, err := st.PruneSnapshots(ctx, cutoff, cutoff); err != nil {
					t.Fatal(err)
				}
				bodies[false] = exportV2
				res := run(false)
				if !res.Changed || res.First || res.SnapshotID == 0 || res.Diff == "" || strings.Contains(res.Diff, "fixture-secret") {
					t.Fatalf("plain change used wrong baseline: %+v", res)
				}
				if len(notifications.events) != 1 || strings.Contains(notifications.events[0].Diff, "fixture-secret") {
					t.Fatalf("wrong change notification: %+v", notifications.events)
				}
				res = run(true)
				if res.Changed || res.First || res.SnapshotID != 0 {
					t.Fatalf("plain change invalidated sensitive baseline: %+v", res)
				}
				res = run(false)
				if res.Changed || res.First || res.SnapshotID != 0 {
					t.Fatalf("newest plain revision was not the baseline: %+v", res)
				}
			})
		}
	}
}
