package mcpserver

import (
	"context"
	"database/sql"
	"encoding/json"
	"log/slog"
	"path/filepath"
	"testing"

	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
)

func TestSnapshotCheckTimesOverMCP(t *testing.T) {
	path := filepath.Join(t.TempDir(), "checks.db")
	st, err := sqlite.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	id, err := st.CreateDevice(ctx, domain.Device{Name: "r1", Address: "x"})
	if err != nil {
		t.Fatal(err)
	}
	s := New(st, nil, slog.New(slog.DiscardHandler), false)
	_, empty, err := s.listSnapshots(ctx, nil, DeviceArg{Device: "r1"})
	if err != nil || len(empty.Snapshots) != 0 {
		t.Fatalf("empty: %+v %v", empty, err)
	}
	if _, err := st.InsertSnapshot(ctx, domain.ConfigSnapshot{DeviceID: id, SHA256: "fixture", Reason: domain.ReasonManual}, []byte{1}, []byte{2}); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, checked := range []string{"2026-01-01 10:00:00", "2026-01-08 12:30:00"} {
		if _, err := db.Exec(`UPDATE config_snapshots SET taken_at = '2026-01-01T10:00:00Z', checked_at = replace(?, ' ', 'T') || 'Z'`, checked); err != nil {
			t.Fatal(err)
		}
		_, result, err := s.listSnapshots(ctx, nil, DeviceArg{Device: "r1"})
		if err != nil {
			t.Fatal(err)
		}
		encoded, err := json.Marshal(result)
		if err != nil {
			t.Fatal(err)
		}
		var decoded struct {
			Snapshots []map[string]any `json:"snapshots"`
		}
		if err := json.Unmarshal(encoded, &decoded); err != nil {
			t.Fatal(err)
		}
		if len(decoded.Snapshots) != 1 || decoded.Snapshots[0]["taken_at"] != "2026-01-01 10:00:00" || decoded.Snapshots[0]["checked_at"] != checked {
			t.Fatalf("serialized check metadata: %s", encoded)
		}
	}
}
