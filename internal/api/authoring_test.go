package api

import (
	"bytes"
	"context"
	"encoding/json"
	"github.com/BlackVS/gonetik/internal/edition"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/driver"
	"github.com/BlackVS/gonetik/internal/jobs"
)

type nopDialer struct{}

func (nopDialer) Dial(context.Context, domain.Device) (driver.Session, error) {
	return nil, context.DeadlineExceeded
}

// TestCreateChangeAndCampaign covers the remote-authoring endpoints: both
// create inert plans (no device I/O), resolve device names to ids, and
// require the admin scope.
func TestCreateChangeAndCampaign(t *testing.T) {
	s, st := newTestServer(t)
	s.Engine = jobs.New(st, nopDialer{}, nil, slog.New(slog.DiscardHandler), 1)
	edition.Current().Configure(s.Engine)
	srv := httptest.NewServer(s.Handler())
	defer srv.Close()
	ctx := context.Background()

	if _, err := st.CreateDevice(ctx, domain.Device{Name: "r1", Address: "x"}); err != nil {
		t.Fatal(err)
	}
	admin := mintToken(t, st, []string{"admin"})
	readOnly := mintToken(t, st, []string{"read"})

	post := func(token, path, body string) *http.Response {
		t.Helper()
		req, _ := http.NewRequest(http.MethodPost, srv.URL+path, bytes.NewBufferString(body))
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}

	// Read scope cannot author.
	if resp := post(readOnly, "/api/v1/changes", `{"title":"t","script":"/ip service set telnet disabled=yes"}`); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("read-scope create change: want 403, got %d", resp.StatusCode)
	}

	if edition.Current().Capabilities.Has("configuration.changes") {
		resp := post(admin, "/api/v1/changes",
			`{"title":"harden","script":"/ip service set telnet disabled=yes","targets":{"devices":["r1"]}}`)
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("create change: want 201, got %d", resp.StatusCode)
		}
		var cRes struct {
			PlanID int64 `json:"plan_id"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&cRes)
		if cRes.PlanID == 0 {
			t.Fatal("no plan id returned")
		}
		plan, err := st.GetChangePlan(ctx, cRes.PlanID)
		if err != nil || plan.Title != "harden" {
			t.Fatalf("plan not stored: %+v err=%v", plan, err)
		}
		cds, _ := st.ChangePlanDevices(ctx, cRes.PlanID)
		if len(cds) != 1 {
			t.Fatalf("plan devices: %+v", cds)
		}

		// Unknown device name is a 400, not a silent empty plan.
		if resp := post(admin, "/api/v1/changes", `{"title":"t","script":"x","targets":{"devices":["ghost"]}}`); resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("unknown device: want 400, got %d", resp.StatusCode)
		}

	} else {
		resp := post(admin, "/api/v1/changes", `{"title":"t","script":"/system identity print"}`)
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("unavailable changes: %d", resp.StatusCode)
		}
		resp.Body.Close()
	}
	resp := post(admin, "/api/v1/campaigns",
		`{"name":"rollout","target_version":"7.24","batch_size":2,"upgrade_firmware":true,"targets":{"devices":["r1"]}}`)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create campaign: want 201, got %d", resp.StatusCode)
	}
	var campRes struct {
		CampaignID int64 `json:"campaign_id"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&campRes)
	camp, err := st.GetCampaign(ctx, campRes.CampaignID)
	if err != nil || camp.TargetVersion != "7.24" || !camp.UpgradeFirmware {
		t.Fatalf("campaign not stored: %+v err=%v", camp, err)
	}

	// Missing canary group is caught at creation time.
	if resp := post(admin, "/api/v1/campaigns", `{"name":"x","target_version":"7.24","canary_group":"nope","targets":{"devices":["r1"]}}`); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("missing canary group: want 400, got %d", resp.StatusCode)
	}
}
