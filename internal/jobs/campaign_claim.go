package jobs

import (
	"context"
	"errors"
	"fmt"
	"time"
)

var (
	campaignLockTTL        = 15 * time.Minute
	campaignLockRenewEvery = campaignLockTTL / 3
)

type campaignClaimKey struct{}

var errCampaignClaimLost = errors.New("campaign claim lost")

func checkCampaignClaim(ctx context.Context) error {
	if check, ok := ctx.Value(campaignClaimKey{}).(func() error); ok {
		return check()
	}
	return nil
}

// Each invocation needs its own owner: two calls on one Engine are competitors.
// Abort deliberately does not claim the campaign; it must stop an active run.
func (e *Engine) claimCampaign(ctx context.Context, id int64) (func() error, func(), error) {
	ttl, renewEvery := campaignLockTTL, campaignLockRenewEvery
	owner := newOwnerID()
	ok, err := e.Store.AcquireCampaignLock(ctx, id, owner, ttl)
	if err != nil {
		return nil, nil, fmt.Errorf("claim campaign %d: %w", id, err)
	}
	if !ok {
		return nil, nil, fmt.Errorf("campaign %d is already running", id)
	}
	hbCtx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(renewEvery)
		defer ticker.Stop()
		for {
			select {
			case <-hbCtx.Done():
				return
			case <-ticker.C:
				if ok, err := e.Store.RenewCampaignLock(hbCtx, id, owner, ttl); err != nil {
					e.Logger.Warn("campaign lease renewal failed", "campaign", id, "error", err)
				} else if !ok {
					e.Logger.Error("campaign lease lost to another runner", "campaign", id)
					return
				}
			}
		}
	}()
	check := func() error {
		checkCtx, cancelCheck := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancelCheck()
		ok, err := e.Store.OwnsCampaignLock(checkCtx, id, owner)
		if err != nil {
			return fmt.Errorf("verify campaign %d claim: %w", id, err)
		}
		if !ok {
			return fmt.Errorf("%w: campaign %d; stopping this runner", errCampaignClaimLost, id)
		}
		return nil
	}
	return check, func() {
		cancel()
		<-done // no in-flight renewal may recreate the released lease
		releaseCtx, releaseCancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer releaseCancel()
		if err := e.Store.ReleaseCampaignLock(releaseCtx, id, owner); err != nil {
			e.Logger.Warn("campaign lease release failed", "campaign", id, "error", err)
		}
	}, nil
}
