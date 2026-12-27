package sqlite

import (
	"context"
	"testing"

	"github.com/BlackVS/gonetik/internal/domain"
)

func TestPreviousSnapshotID(t *testing.T) {
	st := openTest(t)
	ctx := context.Background()
	device := func(name string) int64 {
		t.Helper()
		id, err := st.CreateDevice(ctx, domain.Device{Name: name, Address: name})
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	a, b := device("a"), device("b")
	insert := func(dev int64, sensitive bool) int64 {
		t.Helper()
		id, err := st.InsertSnapshot(ctx, domain.ConfigSnapshot{DeviceID: dev, Sensitive: sensitive}, []byte("test"), []byte("test"))
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	first := insert(a, false)
	second := insert(a, false)
	other := insert(b, false)
	secret := insert(a, true)
	third := insert(a, false)
	earlier := insert(a, false)
	if _, err := st.db.ExecContext(ctx, "UPDATE config_snapshots SET taken_at=CASE WHEN id=? THEN '2026-01-01T00:00:00Z' ELSE '2026-01-02T00:00:00Z' END", earlier); err != nil {
		t.Fatal(err)
	}
	for id, want := range map[int64]int64{earlier: 0, first: earlier, second: first, third: second, secret: 0, other: 0} {
		if got, err := st.PreviousSnapshotID(ctx, id); err != nil || got != want {
			t.Errorf("previous(%d)=%d, want %d, err=%v", id, got, want, err)
		}
	}
}
