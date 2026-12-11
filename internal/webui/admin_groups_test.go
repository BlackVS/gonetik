package webui

import (
	"context"
	"fmt"
	"github.com/go-chi/chi/v5"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/BlackVS/gonetik/internal/domain"
)

func TestGroupMemberSelection(t *testing.T) {
	for _, tc := range []struct {
		name, field, value, csrf string
		status, members          int
	}{
		{"literal name", "device", "router,one", "csrf-test", http.StatusSeeOther, 1},
		{"empty selection", "device", "", "csrf-test", http.StatusBadRequest, 0},
		{"unknown device", "device", "missing", "csrf-test", http.StatusBadRequest, 0},
		{"legacy CSV", "add", "router-two,router-three", "csrf-test", http.StatusSeeOther, 2},
		{"CSRF required", "device", "router,one", "wrong", http.StatusForbidden, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, st := testUI(t)
			ctx := context.Background()
			for _, name := range []string{"router,one", "router-two", "router-three"} {
				if _, err := st.CreateDevice(ctx, domain.Device{Name: name, Address: "192.0.2.1"}); err != nil {
					t.Fatal(err)
				}
			}
			id, err := st.CreateGroup(ctx, "test", false)
			if err != nil {
				t.Fatal(err)
			}
			form := url.Values{tc.field: {tc.value}, "csrf": {tc.csrf}}
			r := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/ui/admin/groups/%d/members", id), strings.NewReader(form.Encode()))
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			w = confirmAction(t, h, r.URL.Path, w)
			members, err := st.GroupDeviceIDs(ctx, id)
			if w.Code != tc.status || err != nil || len(members) != tc.members {
				t.Fatalf("status=%d members=%v err=%v", w.Code, members, err)
			}
		})
	}
}

func TestGroupMemberRemovalAndDeletion(t *testing.T) {
	for _, tc := range []struct {
		name, path, device, csrf string
		reader                   bool
		status                   int
		removed                  bool
	}{
		{"remove", "/ui/admin/groups/1/members/remove", "1", "csrf-test", false, 303, true},
		{"invalid device", "/ui/admin/groups/1/members/remove", "bad", "csrf-test", false, 400, false},
		{"missing member", "/ui/admin/groups/1/members/remove", "99", "csrf-test", false, 404, false},
		{"missing group", "/ui/admin/groups/99/members/remove", "1", "csrf-test", false, 404, false},
		{"CSRF", "/ui/admin/groups/1/members/remove", "1", "wrong", false, 403, false},
		{"reader", "/ui/admin/groups/1/members/remove", "1", "csrf-test", true, 403, false},
		{"nonempty delete", "/ui/admin/groups/1/delete", "1", "csrf-test", false, 409, false},
		{"nonempty selected delete", "/ui/admin/groups/delete", "1", "csrf-test", false, 409, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, st := testUI(t)
			ctx := context.Background()
			dev, err := st.CreateDevice(ctx, domain.Device{Name: "router,one", Address: "192.0.2.1"})
			if err != nil {
				t.Fatal(err)
			}
			var groupIDs []int64
			for _, name := range []string{"home", "other"} {
				g, err := st.CreateGroup(ctx, name, false)
				if err != nil {
					t.Fatal(err)
				}
				groupIDs = append(groupIDs, g)
				if err := st.AddGroupMember(ctx, g, dev); err != nil {
					t.Fatal(err)
				}
			}
			if tc.reader {
				root := chi.NewRouter()
				root.Mount("/ui", Handler(Config{Store: st, Sessions: readSessions{}}))
				h = root
			}
			form := url.Values{"device_id": {tc.device}, "group_id": {fmt.Sprint(groupIDs[0])}, "csrf": {tc.csrf}}
			r := httptest.NewRequest("POST", strings.Replace(tc.path, "/groups/1/", fmt.Sprintf("/groups/%d/", groupIDs[0]), 1), strings.NewReader(form.Encode()))
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			w = confirmAction(t, h, r.URL.Path, w)
			if w.Code != tc.status {
				t.Fatalf("status %d: %s", w.Code, w.Body.String())
			}
			members, err := st.GroupDeviceIDs(ctx, groupIDs[0])
			if err != nil || members[dev] == tc.removed {
				t.Fatalf("membership %v: %v", members, err)
			}
			other, err := st.GroupDeviceIDs(ctx, groupIDs[1])
			if err != nil || !other[dev] {
				t.Fatalf("other membership lost: %v", err)
			}
			if _, err := st.GetDevice(ctx, dev); err != nil {
				t.Fatal(err)
			}
			groups, err := st.ListExplicitGroups(ctx)
			if err != nil || len(groups) != 2 {
				t.Fatalf("groups=%v err=%v", groups, err)
			}
			if tc.removed {
				form = url.Values{"group_id": {fmt.Sprint(groupIDs[0])}, "csrf": {"csrf-test"}}
				r = httptest.NewRequest("POST", "/ui/admin/groups/delete", strings.NewReader(form.Encode()))
				r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				w = httptest.NewRecorder()
				h.ServeHTTP(w, r)
				w = confirmAction(t, h, r.URL.Path, w)
				if w.Code != 303 {
					t.Fatalf("empty deletion status %d", w.Code)
				}
				groups, _ = st.ListExplicitGroups(ctx)
				if len(groups) != 1 || groups[0].Name != "other" {
					t.Fatalf("wrong group deleted: %v", groups)
				}
			}
		})
	}
}
