package webui

import (
	"context"
	"fmt"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestAutomaticGroupForms(t *testing.T) {
	h, st := userUI(t, time.Now())
	ctx := context.Background()
	auto, err := st.GroupByName(ctx, "Default (automatic)")
	if err != nil || auto == 0 {
		t.Fatal("automatic identity missing")
	}
	_, err = st.CreateGroup(ctx, "Branch, east", false)
	if err != nil {
		t.Fatal(err)
	}
	post := func(path string, f url.Values) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest("POST", path, strings.NewReader(f.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return confirmAction(t, h, path, w)
	}
	f := url.Values{"csrf": {"csrf-test"}, "name": {"ungrouped"}, "address": {"192.0.2.1"}, "username": {"backup"}, "generate_key": {"1"}}
	if w := post("/ui/devices", f); w.Code != 303 {
		t.Fatalf("add: %d %s", w.Code, w.Body.String())
	}
	d, err := st.DeviceByName(ctx, "ungrouped")
	if err != nil {
		t.Fatal(err)
	}
	members, err := st.GroupDeviceIDs(ctx, auto)
	if err != nil || !members[d.ID] {
		t.Fatal("UI enrollment missing from Default")
	}
	get := func(path string) string {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		if w.Code != 200 {
			t.Fatalf("GET %s: %d", path, w.Code)
		}
		return w.Body.String()
	}
	page := get(fmt.Sprintf("/ui/devices/%d", d.ID))
	if !strings.Contains(page, "Default (automatic)") || strings.Contains(page, fmt.Sprintf(`name="groups" value="%d"`, auto)) {
		t.Fatal("effective display or explicit-only choices wrong")
	}
	for _, tc := range []struct {
		path   string
		form   url.Values
		status int
	}{
		{fmt.Sprintf("/ui/devices/%d/groups", d.ID), url.Values{"groups": {fmt.Sprint(auto)}}, 400},
		{"/ui/admin/groups/delete", url.Values{"group_id": {fmt.Sprint(auto)}}, 409},
		{fmt.Sprintf("/ui/admin/groups/%d/members", auto), url.Values{"device": {d.Name}}, 400},
		{fmt.Sprintf("/ui/admin/groups/%d/members/remove", auto), url.Values{"device_id": {fmt.Sprint(d.ID)}}, 400},
	} {
		tc.form.Set("csrf", "csrf-test")
		if w := post(tc.path, tc.form); w.Code != tc.status {
			t.Fatalf("protected %s: %d %s", tc.path, w.Code, w.Body.String())
		}
	}
	job := url.Values{"csrf": {"csrf-test"}, "name": {"automatic"}, "kind": {"config_backup"}, "cron": {"0 0 * * *"}, "target_groups": {"Default (automatic)", "Branch, east"}}
	if w := post("/ui/jobs", job); w.Code != 303 {
		t.Fatalf("job: %d %s", w.Code, w.Body.String())
	}
	defs, err := st.ListJobDefs(ctx)
	if err != nil || len(defs) != 1 || len(defs[0].Targets.Groups) != 2 || defs[0].Targets.Groups[1] != "Branch, east" {
		t.Fatalf("literal targets: %+v %v", defs, err)
	}
	job.Set("name", "invalid")
	job.Set("target_groups", "missing")
	if w := post("/ui/jobs", job); w.Code != 400 {
		t.Fatal("invalid group accepted")
	}
	page = get("/ui/campaigns")
	start := strings.Index(page, `name="canary_group"`)
	end := strings.Index(page[start:], "</select>") + start
	if start < 0 || strings.Contains(page[start:end], "Default (automatic)") || !strings.Contains(page, `name="target_groups" value="Default (automatic)"`) {
		t.Fatal("campaign target/canary choices wrong")
	}
}
