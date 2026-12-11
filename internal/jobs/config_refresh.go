package jobs

import (
	"context"
	"time"

	"github.com/BlackVS/gonetik/internal/domain"
)

func (e *Engine) checkCapturedConfig(ctx context.Context, deviceID, snapshotID, runID int64, result *BackupResult) {
	rep, err := e.recordConfigSnapshotCheck(ctx, deviceID, runID, snapshotID)
	if err != nil {
		result.ConfigCheckError = err.Error()
		e.Logger.Warn("backup stored but config check failed", "device", deviceID, "error", err)
		return
	}
	if len(rep.Incomplete) > 0 {
		result.ConfigCheckError = "Assessment incomplete; see Config checks."
	}

}

// Firmware success is already durable. This function cannot install or reboot.
// Failed collection is retried with an ordinary config backup, not an update.
func (e *Engine) finishCampaignConfigRefresh(ctx context.Context, camp domain.UpdateCampaign, deviceID int64) error {
	if !camp.CheckConfigAfterUpdate {
		return nil
	}
	rows, err := e.Store.CampaignDevices(ctx, camp.ID)
	if err != nil {
		return err
	}
	for _, row := range rows {
		if row.DeviceID != deviceID || !campaignNeedsConfigRefresh(camp, row) {
			continue
		}
		if err := e.Store.SetCampaignConfigRefresh(ctx, camp.ID, deviceID, "collecting", ""); err != nil {
			return err
		}
		dev, err := e.Store.GetDevice(ctx, deviceID)
		var result BackupResult
		if err == nil {
			result, err = e.BackupDevice(ctx, dev, false, domain.ReasonManual, 0)
		}
		state, message := "succeeded", ""
		if err != nil || result.ConfigCheckError != "" {
			state = "failed"
			message = "Firmware update succeeded. Configuration collection or checking failed; create a new configuration backup from the device page."
		}
		saveCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		saveErr := e.Store.SetCampaignConfigRefresh(saveCtx, camp.ID, deviceID, state, message)
		cancel()
		if saveErr != nil {
			return saveErr
		}
		return nil
	}
	return nil
}

func campaignNeedsConfigRefresh(camp domain.UpdateCampaign, row domain.CampaignDevice) bool {
	verified := row.State == domain.CDOK || (row.State == domain.CDSkipped && camp.TargetVersion != "" && sameBuild(row.ToVersion, camp.TargetVersion))
	return camp.CheckConfigAfterUpdate && verified && (row.ConfigRefreshState == "" || row.ConfigRefreshState == "collecting")
}
