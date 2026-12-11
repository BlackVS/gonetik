package webui

import (
	"context"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/BlackVS/gonetik/internal/domain"
)

func TestCampaignPageReadsStoredConfigRefresh(t *testing.T) {
	h, s := testUI(t)
	ctx := context.Background()
	id, err := s.CreateDevice(ctx, domain.Device{Name: "router", Address: "unused"})
	if err != nil {
		t.Fatal(err)
	}
	cid, err := s.CreateCampaign(ctx, domain.UpdateCampaign{Name: "update", State: domain.CampaignDone, CheckConfigAfterUpdate: true})
	if err != nil {
		t.Fatal(err)
	}
	if err = s.AddCampaignDevice(ctx, domain.CampaignDevice{CampaignID: cid, DeviceID: id, State: domain.CDOK, ToVersion: "7.25.2"}); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ state, status, tone string }{{"collecting", "In progress", "neutral"}, {"succeeded", "Completed", "ok"}, {"failed", "Failed", "bad"}} {
		message := ""
		if tc.state == "failed" {
			message = "Collection failed; firmware remains updated."
		}
		if err = s.SetCampaignConfigRefresh(ctx, cid, id, tc.state, message); err != nil {
			t.Fatal(err)
		}
		for _, suffix := range []string{"", "/devices-fragment"} {
			w := httptest.NewRecorder()
			r := httptest.NewRequest("GET", fmt.Sprintf("/ui/campaigns/%d%s", cid, suffix), nil)
			h.ServeHTTP(w, r)
			body := w.Body.String()
			want := fmt.Sprintf("<span>Collect plain configuration and run Config checks</span> <strong class=\"step-%s\">%s</strong>", tc.tone, tc.status)
			if w.Code != 200 || !strings.Contains(body, want) || !strings.Contains(body, "pill-ok\">Completed") || strings.Count(body, "<strong class=\"step-ok\">Completed</strong>") < 3 || (message != "" && !strings.Contains(body, message)) {
				t.Fatalf("%s %s: status=%d, missing stored outcome or firmware success", tc.state, suffix, w.Code)
			}
		}
	}
}
