package webui

import (
	"github.com/BlackVS/gonetik/internal/domain"
	"testing"
)

func TestCampaignConfigRefreshProgressPreservesFirmwareSuccess(t *testing.T) {
	for _, tc := range []struct{ state, status string }{{"collecting", "In progress"}, {"succeeded", "Completed"}, {"failed", "Failed"}} {
		steps := campaignSteps(domain.UpdateCampaign{CheckConfigAfterUpdate: true}, domain.CampaignDevice{State: domain.CDOK, ConfigRefreshState: tc.state})
		if len(steps) != 4 || steps[3].Status != tc.status {
			t.Fatalf("post-update result: %+v", steps)
		}
		for _, step := range steps[:3] {
			if step.Status != "Completed" {
				t.Fatalf("firmware success lost: %+v", steps)
			}
		}
	}
	steps := campaignSteps(domain.UpdateCampaign{}, domain.CampaignDevice{State: domain.CDOK})
	if len(steps) != 3 {
		t.Fatal("unchecked choice added a stage")
	}
}
