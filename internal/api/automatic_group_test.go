package api

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/BlackVS/gonetik/internal/jobs"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestAutomaticGroupREST(t *testing.T) {
	s, st := newTestServer(t)
	s.Engine = jobs.New(st, nopDialer{}, nil, slog.New(slog.DiscardHandler), 1)
	s.Engine.Box = newBox(t)
	srv := httptest.NewServer(s.Handler())
	defer srv.Close()
	admin := restClient{t, srv.URL, mintToken(t, st, []string{"admin"})}
	reader := restClient{t, srv.URL, mintToken(t, st, []string{"read"})}
	admin.expect("POST", "/api/v1/devices", `{"name":"ungrouped","address":"192.0.2.1","username":"test","password":"fixture"}`, http.StatusCreated)
	resp := reader.expect("GET", "/api/v1/groups", "", http.StatusOK)
	defer resp.Body.Close()
	var groups []sqlite.DeviceGroup
	if err := json.NewDecoder(resp.Body).Decode(&groups); err != nil {
		t.Fatal(err)
	}
	if len(groups) != 1 || !groups[0].Automatic() || groups[0].Members != 1 {
		t.Fatalf("effective API listing: %+v", groups)
	}
	auto := groups[0].ID
	path := fmt.Sprintf("/api/v1/groups/%d", auto)
	admin.expect("DELETE", path, "", http.StatusConflict)
	admin.expect("PUT", path+"/members", `{"add":["ungrouped"]}`, http.StatusBadRequest)
	admin.expect("PUT", path+"/members", `{"remove":["ungrouped"]}`, http.StatusBadRequest)
	reader.expect("PUT", path+"/members", `{"remove":["ungrouped"]}`, http.StatusForbidden)
	members, err := st.GroupDeviceIDs(context.Background(), auto)
	if err != nil || len(members) != 1 {
		t.Fatal("rejected mutation changed membership")
	}
}
