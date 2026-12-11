package sqlite

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/BlackVS/gonetik/internal/domain"
)

func TestPruneSnapshotsPreservesModeBaselines(t *testing.T) {
	for _, changed := range []bool{false, true} {
		t.Run(fmt.Sprintf("changed=%t", changed), func(t *testing.T) {
			st := openTest(t)
			ctx := context.Background()
			at := time.Date(2026, 10, 26, 0, 0, 0, 0, time.UTC)
			want := map[int64]bool{}
			for deviceIndex, name := range []string{"fixture-a", "fixture-b"} {
				deviceID, err := st.CreateDevice(ctx, domain.Device{Name: name, Address: "x"})
				if err != nil {
					t.Fatal(err)
				}
				ages := []int{800, 400}
				if deviceIndex == 1 {
					ages = []int{60, 10}
				}
				for _, sensitive := range []bool{false, true} {
					for revision, age := range ages {
						id, err := st.InsertSnapshot(ctx, domain.ConfigSnapshot{DeviceID: deviceID, Sensitive: sensitive, Changed: changed, SHA256: "fixture"}, []byte{1}, []byte{2})
						if err != nil {
							t.Fatal(err)
						}
						// Every newest row survives. The 60-day older row survives
						// only under the longer retention window for changed revisions.
						if revision == 1 || (age == 60 && changed) {
							want[id] = true
						}
						if _, err := st.db.Exec(`UPDATE config_snapshots SET taken_at = ?, checked_at = ? WHERE id = ?`, at.AddDate(0, 0, -age).Format(time.RFC3339), at.Format(time.RFC3339), id); err != nil {
							t.Fatal(err)
						}
					}
				}
			}
			n, err := st.PruneSnapshots(ctx, at.AddDate(0, 0, -30), at.AddDate(0, 0, -365))
			wantPruned := int64(4)
			if changed {
				wantPruned = 2
			}
			if err != nil || n != wantPruned {
				t.Fatalf("pruned %d rows, want %d; error: %v", n, wantPruned, err)
			}
			rows, err := st.db.Query(`SELECT id FROM config_snapshots`)
			if err != nil {
				t.Fatal(err)
			}
			defer rows.Close()
			for rows.Next() {
				var id int64
				if err := rows.Scan(&id); err != nil {
					t.Fatal(err)
				}
				if !want[id] {
					t.Errorf("expired older revision %d survived", id)
				}
				delete(want, id)
			}
			if err := rows.Err(); err != nil {
				t.Fatal(err)
			}
			if len(want) != 0 {
				t.Fatalf("required rows were pruned: %v", want)
			}
		})
	}
}

func TestPruneSnapshotsPreservesRollbackReferences(t *testing.T) {
	for _, sensitive := range []bool{false, true} {
		for _, changed := range []bool{false, true} {
			t.Run(fmt.Sprintf("sensitive=%t/changed=%t", sensitive, changed), func(t *testing.T) {
				s := openTest(t)
				ctx := context.Background()
				dev, err := s.CreateDevice(ctx, domain.Device{Name: "fixture", Address: "x"})
				if err != nil {
					t.Fatal(err)
				}
				var ids []int64
				for i := 0; i < 3; i++ {
					id, err := s.InsertSnapshot(ctx, domain.ConfigSnapshot{DeviceID: dev, Sensitive: sensitive, Changed: changed, SHA256: "fixture"}, []byte{1}, []byte{2})
					if err != nil {
						t.Fatal(err)
					}
					ids = append(ids, id)
				}
				if _, err := s.db.Exec(`UPDATE config_snapshots SET taken_at = '2020-01-01T00:00:00Z'`); err != nil {
					t.Fatal(err)
				}
				plan, err := s.CreateChangePlan(ctx, domain.ChangePlan{Title: "rollback", Script: "x"}, []int64{dev})
				if err != nil {
					t.Fatal(err)
				}
				if err := s.SetChangePlanDeviceResult(ctx, plan, dev, domain.ChangeDevApplied, ids[0], 0, "", ""); err != nil {
					t.Fatal(err)
				}
				cutoff := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
				if n, err := s.PruneSnapshots(ctx, cutoff, cutoff); err != nil || n != 1 {
					t.Fatalf("pruned %d, want ordinary expired row only: %v", n, err)
				}
				for i, id := range ids {
					var exists bool
					if err := s.db.QueryRow(`SELECT EXISTS (SELECT 1 FROM config_snapshots WHERE id = ?)`, id).Scan(&exists); err != nil {
						t.Fatal(err)
					}
					if exists != (i != 1) {
						t.Fatalf("snapshot %d exists=%t", id, exists)
					}
				}
				if err := s.SetChangePlanDeviceResult(ctx, plan, dev, domain.ChangeDevApplied, 0, 0, "", ""); err != nil {
					t.Fatal(err)
				}
				if n, err := s.PruneSnapshots(ctx, cutoff, cutoff); err != nil || n != 1 {
					t.Fatalf("released reference: pruned %d, want 1: %v", n, err)
				}
			})
		}
	}
}
