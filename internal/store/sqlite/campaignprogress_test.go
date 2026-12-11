package sqlite

import (
	"context"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/BlackVS/gonetik/internal/domain"
)

func TestCampaignProgressConsistentWithCompletion(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "state.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	writer, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	device, err := s.CreateDevice(ctx, domain.Device{Name: "router", Address: "x"})
	if err != nil {
		t.Fatal(err)
	}
	id, err := s.CreateCampaign(ctx, domain.UpdateCampaign{Name: "activation", State: domain.CampaignDone})
	if err != nil {
		t.Fatal(err)
	}
	if err = s.AddCampaignDevice(ctx, domain.CampaignDevice{CampaignID: id, DeviceID: device, State: domain.CDOK}); err != nil {
		t.Fatal(err)
	}
	finished := make(chan error, 1)
	go func() {
		for i := 0; i < 100; i++ {
			for _, active := range []bool{true, false} {
				tx, e := writer.db.BeginTx(ctx, nil)
				if e != nil {
					finished <- e
					return
				}
				campState, deviceState := "done", "ok"
				if active {
					campState, deviceState = "awaiting_reboot", "awaiting_reboot"
				}
				_, e = tx.ExecContext(ctx, `UPDATE update_campaigns SET state=? WHERE id=?`, campState, id)
				if e == nil {
					_, e = tx.ExecContext(ctx, `UPDATE update_campaign_devices SET state=? WHERE campaign_id=?`, deviceState, id)
				}
				if e == nil {
					_, e = tx.ExecContext(ctx, `DELETE FROM campaign_locks WHERE campaign_id=?`, id)
				}
				if e == nil && active {
					_, e = tx.ExecContext(ctx, `INSERT INTO campaign_locks(campaign_id,owner,expires_at) VALUES(?,?,?)`, id, "worker", time.Now().UTC().Add(time.Hour).Format(campaignLockTime))
				}
				if e != nil {
					tx.Rollback()
					finished <- e
					return
				}
				if e = tx.Commit(); e != nil {
					finished <- e
					return
				}
			}
		}
		finished <- nil
	}()
	var failure error
	for i := 0; i < 200; i++ {
		camp, rows, total, active, e := s.CampaignProgressPage(ctx, id, 25, 0)
		if e != nil {
			failure = e
			break
		}
		if total != 1 || len(rows) != 1 || (rows[0].State == domain.CDAwaitingReboot) != active || (camp.State == domain.CampaignAwaitingReboot) != active {
			failure = fmt.Errorf("mixed completion snapshot: %+v %+v total=%d active=%v", camp, rows, total, active)
			break
		}
	}
	if err := <-finished; err != nil {
		t.Fatal(err)
	}
	if failure != nil {
		t.Fatal(failure)
	}
}
