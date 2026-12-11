package jobs

import (
	"context"
	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/securityfeed"
)

func (e *Engine) EnqueueSecurityRefresh(ctx context.Context) (int64, bool, error) {
	id, added, err := e.Store.EnqueueSecurityRefresh(ctx)
	e.poke()
	return id, added, err
}

func securityRefreshTask(ctx context.Context, e *Engine, run domain.JobRun) (string, error) {
	receipt, err := e.refreshSecuritySourcesReceipt(ctx, true, securityfeed.Client{})
	return "Public source refresh only. Routers were not contacted. Run a Security check to update saved fleet counts.\n" + receipt, err
}
