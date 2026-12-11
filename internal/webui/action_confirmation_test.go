package webui

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/BlackVS/gonetik/internal/domain"
)

func postAction(h http.Handler, path string, form url.Values) *httptest.ResponseRecorder {
	r := httptest.NewRequest("POST", path, strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func confirmAction(t *testing.T, h http.Handler, path string, w *httptest.ResponseRecorder) *httptest.ResponseRecorder {
	t.Helper()
	_, rest, found := strings.Cut(w.Body.String(), `name="intent" value="`)
	if !found {
		return w
	}
	intent, _, _ := strings.Cut(rest, `"`)
	return postAction(h, path, url.Values{"csrf": {"csrf-test"}, "intent": {intent}})
}

func TestBackupRequiresOneUseConfirmation(t *testing.T) {
	for _, action := range []string{"backup", "binary-backup"} {
		t.Run(action, func(t *testing.T) {
			h, st := testUI(t)
			ctx := context.Background()
			if _, err := st.CreateDevice(ctx, domain.Device{Name: "router", Address: "192.0.2.1"}); err != nil {
				t.Fatal(err)
			}
			path := "/ui/devices/1/" + action
			w := postAction(h, path, url.Values{"csrf": {"csrf-test"}})
			if !strings.Contains(w.Body.String(), "Create a ") || !strings.Contains(w.Body.String(), "192.0.2.1") || !strings.Contains(w.Body.String(), "Gonetik will connect") {
				t.Fatal(w.Body.String())
			}
			runs, err := st.ListRuns(ctx, 10)
			if err != nil || len(runs) != 0 {
				t.Fatalf("first click queued work: %v %v", runs, err)
			}
			confirmed := confirmAction(t, h, path, w)
			if confirmed.Code != 303 {
				t.Fatalf("confirm: %d %s", confirmed.Code, confirmed.Body.String())
			}
			runs, err = st.ListRuns(ctx, 10)
			if err != nil || len(runs) != 1 {
				t.Fatalf("confirmed runs: %v %v", runs, err)
			}
			if replay := confirmAction(t, h, path, w); replay.Code != 400 {
				t.Fatalf("replay: %d", replay.Code)
			}
			runs, err = st.ListRuns(ctx, 10)
			if err != nil || len(runs) != 1 {
				t.Fatal("replay created a duplicate")
			}
		})
	}
}

func TestRemovalConfirmationNamesStoredResources(t *testing.T) {
	h, st := testUI(t)
	ctx := context.Background()
	device, err := st.CreateDevice(ctx, domain.Device{Name: "Edge router", Address: "192.0.2.4"})
	if err != nil {
		t.Fatal(err)
	}
	group, err := st.CreateGroup(ctx, "Branch routers", false)
	if err != nil {
		t.Fatal(err)
	}
	credential, err := st.CreateCredential(ctx, "Router key", "service", []byte("fixture"))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		path string
		form url.Values
		want []string
	}{
		{"/ui/admin/groups/delete", url.Values{"group_id": {fmt.Sprint(group)}}, []string{"Branch routers", "Delete group", "campaign references"}},
		{fmt.Sprintf("/ui/admin/groups/%d/members/remove", group), url.Values{"device_id": {fmt.Sprint(device)}}, []string{"Edge router", "192.0.2.4", "Branch routers", "Remove from group"}},
		{fmt.Sprintf("/ui/admin/credentials/%d/delete", credential), url.Values{}, []string{"Router key", "Delete credential", "stored login credentials"}},
	} {
		tc.form.Set("csrf", "csrf-test")
		w := postAction(h, tc.path, tc.form)
		for _, want := range tc.want {
			if !strings.Contains(w.Body.String(), want) {
				t.Fatalf("%s missing %q: %s", tc.path, want, w.Body.String())
			}
		}
	}
}
