package sqlite

import (
	"context"
	"fmt"
	"testing"

	"github.com/BlackVS/gonetik/internal/domain"
)

func TestRecoveryBrowseBoundsAndVisibility(t *testing.T) {
	s := openTest(t)
	ctx, release := recoveryGuard(t, s)
	defer release()
	for i := 0; i < 27; i++ {
		id, _, p := recoveryFixture(t, s, ctx)
		p.IntentDigest = fmt.Sprintf("%064x", i+1)
		recoveryOK(t, s.PrepareRecoveryOperation(ctx, id, 1, p))
		if i < 26 {
			recoveryOK(t, s.CommitRecoveryOperation(ctx, id, 2, p.PreviewDigest))
		}
	}
	rows, total, err := s.RecoveryPage(ctx, 25, 0)
	recoveryOK(t, err)
	if len(rows) != 25 || total != 26 {
		t.Fatal("unbounded or hidden list", len(rows), total)
	}
	second, total, err := s.RecoveryPage(ctx, 25, 25)
	recoveryOK(t, err)
	if len(second) != 1 || total != 26 {
		t.Fatal("wrong second page")
	}
	for _, row := range rows {
		if row.ID == second[0].ID {
			t.Fatal("duplicate page row")
		}
	}
	for i := 0; i < 30; i++ {
		_, err := s.CreateDevice(context.Background(), domain.Device{Name: fmt.Sprintf("router-%02d", i), Address: "192.0.2.1"})
		recoveryOK(t, err)
	}
	targets, total, err := s.RecoveryTargets(ctx, "router-", 25, 25)
	recoveryOK(t, err)
	if len(targets) != 5 || total != 30 {
		t.Fatal("unbounded target search")
	}
	targets, total, err = s.RecoveryTargets(ctx, "%", 25, 0)
	recoveryOK(t, err)
	if len(targets) != 0 || total != 0 {
		t.Fatal("search interpreted wildcard")
	}
}
