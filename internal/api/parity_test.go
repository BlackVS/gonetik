package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/snapshot"
)

// TestGroupTokenAndSnapshotDiffEndpoints covers the REST parity surfaces:
// group CRUD + membership, token list/revoke, and the snapshot diff.
func TestGroupTokenAndSnapshotDiffEndpoints(t *testing.T) {
	s, st := newTestServer(t)
	srv := httptest.NewServer(s.Handler())
	defer srv.Close()
	ctx := context.Background()

	devID, _ := st.CreateDevice(ctx, domain.Device{Name: "r1", Address: "x"})
	admin := mintToken(t, st, []string{"admin"})
	readOnly := mintToken(t, st, []string{"read"})

	do := func(method, token, path, body string) *http.Response {
		t.Helper()
		req, _ := http.NewRequest(method, srv.URL+path, bytes.NewBufferString(body))
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}

	// Groups: create (admin only), membership, list, delete.
	if resp := do("POST", readOnly, "/api/v1/groups", `{"name":"edge"}`); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("read-scope group create: want 403, got %d", resp.StatusCode)
	}
	resp := do("POST", admin, "/api/v1/groups", `{"name":"edge","canary":true}`)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("group create: want 201, got %d", resp.StatusCode)
	}
	var gRes struct {
		GroupID int64 `json:"group_id"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&gRes)

	if resp := do("PUT", admin, fmt.Sprintf("/api/v1/groups/%d/members", gRes.GroupID), `{"add":["r1"]}`); resp.StatusCode != http.StatusOK {
		t.Fatalf("add member: want 200, got %d", resp.StatusCode)
	}
	if resp := do("PUT", admin, fmt.Sprintf("/api/v1/groups/%d/members", gRes.GroupID), `{"add":["ghost"]}`); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("unknown member: want 400, got %d", resp.StatusCode)
	}
	resp = do("GET", readOnly, "/api/v1/groups", "")
	var groups []struct {
		Name    string `json:"Name"`
		Members int    `json:"Members"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&groups)
	if resp.StatusCode != http.StatusOK || len(groups) != 2 || groups[1].Name != "edge" || groups[1].Members != 1 {
		t.Fatalf("group list: %d %+v", resp.StatusCode, groups)
	}
	if resp := do("DELETE", admin, fmt.Sprintf("/api/v1/groups/%d", gRes.GroupID), ""); resp.StatusCode != http.StatusConflict {
		t.Fatalf("nonempty group delete: want 409, got %d", resp.StatusCode)
	}
	if members, err := st.GroupDeviceIDs(ctx, gRes.GroupID); err != nil || !members[devID] {
		t.Fatalf("rejected deletion changed membership: %v %v", members, err)
	}
	if resp := do("PUT", admin, fmt.Sprintf("/api/v1/groups/%d/members", gRes.GroupID), `{"remove":["r1"]}`); resp.StatusCode != http.StatusOK {
		t.Fatalf("remove member: want 200, got %d", resp.StatusCode)
	}
	if resp := do("DELETE", admin, fmt.Sprintf("/api/v1/groups/%d", gRes.GroupID), ""); resp.StatusCode != http.StatusOK {
		t.Fatalf("group delete: want 200, got %d", resp.StatusCode)
	}

	// Tokens: list shows metadata (admin only), revoke kills a token.
	if err := st.CreateToken(ctx, "victim", HashToken("victim-secret"), []string{"read"}, nil); err != nil {
		t.Fatal(err)
	}
	if resp := do("GET", "victim-secret", "/api/v1/devices", ""); resp.StatusCode != http.StatusOK {
		t.Fatalf("victim token should work before revocation: %d", resp.StatusCode)
	}
	if resp := do("GET", readOnly, "/api/v1/tokens", ""); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("read-scope token list: want 403, got %d", resp.StatusCode)
	}
	if resp := do("GET", admin, "/api/v1/tokens", ""); resp.StatusCode != http.StatusOK {
		t.Fatalf("token list: want 200, got %d", resp.StatusCode)
	}
	if resp := do("DELETE", admin, "/api/v1/tokens/victim", ""); resp.StatusCode != http.StatusOK {
		t.Fatalf("token revoke: want 200, got %d", resp.StatusCode)
	}
	if resp := do("GET", "victim-secret", "/api/v1/devices", ""); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("revoked token still accepted: %d", resp.StatusCode)
	}

	// Snapshot diff: two snapshots, default = most recent pair.
	if _, err := st.InsertSnapshot(ctx, domain.ConfigSnapshot{DeviceID: devID, SHA256: "a", Reason: domain.ReasonManual},
		snapshot.Compress("/ip pool\nadd name=a ranges=1.1.1.1\n"), snapshot.Compress("/ip pool\nadd name=a ranges=1.1.1.1\n")); err != nil {
		t.Fatal(err)
	}
	if _, err := st.InsertSnapshot(ctx, domain.ConfigSnapshot{DeviceID: devID, SHA256: "b", Changed: true, Reason: domain.ReasonManual},
		snapshot.Compress("/ip pool\nadd name=a ranges=2.2.2.2\n"), snapshot.Compress("/ip pool\nadd name=a ranges=2.2.2.2\n")); err != nil {
		t.Fatal(err)
	}
	resp = do("GET", readOnly, "/api/v1/devices/1/snapshot-diff", "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("snapshot diff: want 200, got %d", resp.StatusCode)
	}
	var diffRes struct {
		Diff string `json:"diff"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&diffRes)
	if diffRes.Diff == "" || !bytes.Contains([]byte(diffRes.Diff), []byte("/ip pool")) {
		t.Fatalf("diff: %q", diffRes.Diff)
	}
	// A snapshot id from another device is refused.
	if resp := do("GET", readOnly, "/api/v1/devices/999/snapshot-diff?old=1&new=2", ""); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("foreign device diff: want 404, got %d", resp.StatusCode)
	}
}
