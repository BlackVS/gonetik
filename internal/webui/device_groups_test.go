package webui

import (
	"context"
	"fmt"
	"log/slog"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
)

func TestDeviceGroupForms(t *testing.T) {
	h, st := userUI(t, time.Now())
	ctx := context.Background()
	group, err := st.CreateGroup(ctx, "Home", false)
	if err != nil {
		t.Fatal(err)
	}
	post := func(path string, f url.Values) *httptest.ResponseRecorder {
		req := httptest.NewRequest("POST", path, strings.NewReader(f.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		return w
	}
	f := url.Values{"csrf": {"csrf-test"}, "name": {"group-router"}, "address": {"192.0.2.1"}, "username": {"backup"}, "generate_key": {"1"}, "groups": {fmt.Sprint(group)}}
	w := post("/ui/devices", f)
	if w.Code != 303 {
		t.Fatalf("create: %d", w.Code)
	}
	dev, err := st.DeviceByName(ctx, "group-router")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(w.Header().Get("Location"), fmt.Sprintf("/ui/devices/%d/setup", dev.ID)) {
		t.Fatal("lost generated-key redirect")
	}
	ids, err := st.DeviceGroupIDs(ctx, dev.ID)
	if err != nil || !ids[group] {
		t.Fatal("initial group missing")
	}
	path := fmt.Sprintf("/ui/devices/%d/groups", dev.ID)
	for _, bad := range []string{"no", "0", "-1", "999999"} {
		if w := post(path, url.Values{"csrf": {"csrf-test"}, "groups": {bad}}); w.Code != 400 {
			t.Fatalf("invalid selection %s: %d", bad, w.Code)
		}
		ids, _ = st.DeviceGroupIDs(ctx, dev.ID)
		if !ids[group] {
			t.Fatal("invalid edit removed membership")
		}
	}
	if w := post(path, url.Values{}); w.Code != 403 {
		t.Fatal("missing CSRF accepted")
	}
	reader := chi.NewRouter()
	reader.Mount("/ui", Handler(Config{Store: st, Sessions: readSessions{}, Logger: slog.New(slog.DiscardHandler)}))
	req := httptest.NewRequest("POST", path, strings.NewReader("csrf=csrf-test"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w = httptest.NewRecorder()
	reader.ServeHTTP(w, req)
	if w.Code != 403 {
		t.Fatal("reader changed groups")
	}
	if w := post(path, url.Values{"csrf": {"csrf-test"}}); w.Code != 303 {
		t.Fatal("clear failed")
	}
	ids, _ = st.DeviceGroupIDs(ctx, dev.ID)
	if len(ids) != 0 {
		t.Fatal("clear retained groups")
	}
	f.Set("name", "invalid-router")
	f.Set("groups", "999999")
	if w := post("/ui/devices", f); w.Code != 400 {
		t.Fatal("invalid creation accepted")
	}
	creds, _ := st.ListCredentials(ctx)
	if len(creds) != 1 {
		t.Fatal("invalid creation left credential")
	}
}
