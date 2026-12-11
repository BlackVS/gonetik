package jobs

import "context"

func (e *Engine) automaticMaintenanceAllowed(ctx context.Context) bool {
	h, err := e.Store.GetMaintenanceHold(ctx)
	if err != nil {
		e.Logger.Error("automatic maintenance suspended: cannot read maintenance hold", "error", err)
		return false
	}
	return !h.Held
}
