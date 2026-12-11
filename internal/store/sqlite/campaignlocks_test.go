package sqlite

import (
	"context"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/BlackVS/gonetik/internal/domain"
)

func TestCampaignLockAcrossConnections(t *testing.T) {
	path := filepath.Join(t.TempDir(), "campaign.db")
	a, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	b, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	ctx := context.Background()
	id, err := a.CreateCampaign(ctx, domain.UpdateCampaign{Name: "claim"})
	if err != nil {
		t.Fatal(err)
	}
	start := make(chan struct{})
	results := make(chan string, 2)
	var wg sync.WaitGroup
	for owner, store := range map[string]*Store{"a": a, "b": b} {
		wg.Add(1)
		go func(owner string, store *Store) {
			defer wg.Done()
			<-start
			ok, err := store.AcquireCampaignLock(ctx, id, owner, time.Minute)
			if err != nil {
				t.Errorf("acquire: %v", err)
			}
			if ok {
				results <- owner
			}
		}(owner, store)
	}
	close(start)
	wg.Wait()
	close(results)
	var winners []string
	for owner := range results {
		winners = append(winners, owner)
	}
	if len(winners) != 1 {
		t.Fatalf("campaign has %d owners", len(winners))
	}
	winner := winners[0]
	if ok, err := a.AcquireCampaignLock(ctx, id, winner, -time.Second); err != nil || !ok {
		t.Fatalf("expire: %v %v", ok, err)
	}
	if ok, err := a.RenewCampaignLock(ctx, id, winner, time.Minute); err != nil || ok {
		t.Fatalf("expired invocation renewed: %v %v", ok, err)
	}
	if ok, err := b.AcquireCampaignLock(ctx, id, "replacement", time.Minute); err != nil || !ok {
		t.Fatalf("recover expired claim: %v %v", ok, err)
	}
	if err := a.ReleaseCampaignLock(ctx, id, winner); err != nil {
		t.Fatal(err)
	}
	if ok, err := b.OwnsCampaignLock(ctx, id, "replacement"); err != nil || !ok {
		t.Fatalf("stale release removed replacement: %v %v", ok, err)
	}
	if err := b.ReleaseCampaignLock(ctx, id, "replacement"); err != nil {
		t.Fatal(err)
	}
	if ok, err := a.RenewCampaignLock(ctx, id, winner, time.Minute); err != nil || ok {
		t.Fatalf("stale invocation resurrected after successor exit: %v %v", ok, err)
	}
	if ok, err := a.AcquireCampaignLock(ctx, id, "next", time.Minute); err != nil || !ok {
		t.Fatalf("release did not free claim: %v %v", ok, err)
	}
}
