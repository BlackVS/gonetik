package webui

import (
	"context"
	"fmt"
	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
	"github.com/go-chi/chi/v5"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"testing"
)

func TestJobEditPreservesHistoryAndRejectsConflicts(t *testing.T) {
	h, st := testUI(t)
	ctx := context.Background()
	dev, err := st.CreateDevice(ctx, domain.Device{Name: "router, one", Address: "192.0.2.1"})
	if err != nil {
		t.Fatal(err)
	}
	group, err := st.CreateGroup(ctx, "home, group", false)
	if err != nil {
		t.Fatal(err)
	}
	_ = group
	id, err := st.CreateJobDef(ctx, domain.JobDefinition{Name: "weekly", Kind: domain.JobConfigBackup, CronExpr: "0 2 * * 0", Targets: domain.TargetSelector{Devices: []int64{dev}, Groups: []string{"home, group"}}, Params: map[string]string{"future-option": "keep"}, Enabled: false})
	if err != nil {
		t.Fatal(err)
	}
	run, _, err := st.EnqueueRun(ctx, domain.JobConfigBackup, dev, id)
	if err != nil {
		t.Fatal(err)
	}
	if err = st.FinishRun(ctx, run, domain.JobSucceeded, "saved-output", ""); err != nil {
		t.Fatal(err)
	}
	before, _ := st.RunByID(ctx, run)
	def, _ := st.JobDefByID(ctx, id)
	form := url.Values{"csrf": {"csrf-test"}, "version": {sqlite.JobDefinitionVersion(def)}, "name": {"daily"}, "cron": {"10 0 * * *"}, "target_devices": {fmt.Sprint(dev)}, "target_groups": {"home, group"}, "target_tags": {"home"}, "sensitive": {"false"}}
	path := fmt.Sprintf("/ui/jobs/%d/edit", id)
	request := func(handler http.Handler, method string, values url.Values) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		req := httptest.NewRequest(method, path, strings.NewReader(values.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("HX-Request", "true")
		handler.ServeHTTP(w, req)
		return w
	}
	page := request(h, "GET", nil)
	if page.Code != 200 || !strings.Contains(page.Body.String(), "router, one") || !strings.Contains(page.Body.String(), `value="home, group" checked`) {
		t.Fatalf("prefill: %d %s", page.Code, page.Body.String())
	}
	for _, v := range []struct{ key, value string }{{"cron", "bad"}, {"target_devices", "999999"}, {"target_groups", "gone"}, {"sensitive", "true"}} {
		old := append([]string(nil), form[v.key]...)
		form.Set(v.key, v.value)
		w := request(h, "POST", form)
		if w.Code != 400 && w.Code != 409 {
			t.Fatalf("accepted %s: %d", v.key, w.Code)
		}
		form[v.key] = old
		got, _ := st.JobDefByID(ctx, id)
		if !reflect.DeepEqual(got, def) {
			t.Fatalf("invalid %s changed definition", v.key)
		}
	}
	if w := request(h, "POST", form); w.Code != 200 || w.Header().Get("HX-Redirect") == "" {
		t.Fatalf("save: %d %s", w.Code, w.Body.String())
	}
	updated, _ := st.JobDefByID(ctx, id)
	if updated.ID != id || updated.Enabled || updated.Name != "daily" || updated.CronExpr != "10 0 * * *" || updated.Params["future-option"] != "keep" {
		t.Fatalf("definition: %+v", updated)
	}
	after, _ := st.RunByID(ctx, run)
	if !reflect.DeepEqual(before, after) {
		t.Fatal("history changed")
	}
	runs, _ := st.ListRuns(ctx, 20)
	if len(runs) != 1 {
		t.Fatal("save enqueued a run")
	}
	if w := request(h, "POST", form); w.Code != 409 {
		t.Fatal("stale form accepted")
	}
	form.Set("version", sqlite.JobDefinitionVersion(updated))
	_, _, err = st.EnqueueRun(ctx, domain.JobConfigBackup, dev, id)
	if err != nil {
		t.Fatal(err)
	}
	if w := request(h, "POST", form); w.Code != 409 || !strings.Contains(w.Body.String(), "queued or running") {
		t.Fatal("active work not guarded")
	}
	reader := chi.NewRouter()
	reader.Mount("/ui", Handler(Config{Store: st, Sessions: readSessions{}, Logger: slog.New(slog.DiscardHandler)}))
	for _, method := range []string{"GET", "POST"} {
		if w := request(reader, method, form); w.Code != 403 {
			t.Fatal("reader admitted")
		}
	}
	form.Del("csrf")
	if w := request(h, "POST", form); w.Code != 403 {
		t.Fatal("missing csrf accepted")
	}
}

func TestJobEditMissingSavedTargetsRemainVisible(t *testing.T) {
	h, st := testUI(t)
	ctx := context.Background()
	id, err := st.CreateJobDef(ctx, domain.JobDefinition{Name: "stale", Kind: domain.JobFacts, CronExpr: "@daily", Targets: domain.TargetSelector{Devices: []int64{999}, Groups: []string{"gone"}}, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", fmt.Sprintf("/ui/jobs/%d/edit", id), nil))
	for _, want := range []string{`value="999" checked`, "Unavailable device #999", `value="gone" checked`, "gone (unavailable)"} {
		if !strings.Contains(w.Body.String(), want) {
			t.Fatalf("missing %s", want)
		}
	}
}

func TestJobEditUpdateChannel(t *testing.T) {
	h, st := testUI(t)
	ctx := context.Background()
	id, err := st.CreateJobDef(ctx, domain.JobDefinition{Name: "updates", Kind: domain.JobUpdateCheck, CronExpr: "@daily", Params: map[string]string{"channel": "legacy-channel", "future-option": "keep"}, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	path := fmt.Sprintf("/ui/jobs/%d/edit", id)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
	if w.Code != 200 || !strings.Contains(w.Body.String(), `value="legacy-channel" selected`) {
		t.Fatal("stored channel missing from editor")
	}
	for _, channel := range []string{"invalid-channel", "legacy-channel", "stable", ""} {
		def, err := st.JobDefByID(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		form := url.Values{"csrf": {"csrf-test"}, "version": {sqlite.JobDefinitionVersion(def)}, "name": {def.Name}, "cron": {def.CronExpr}, "channel": {channel}}
		r := httptest.NewRequest("POST", path, strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w = httptest.NewRecorder()
		h.ServeHTTP(w, r)
		got, err := st.JobDefByID(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		if channel == "invalid-channel" {
			if w.Code != 400 || !reflect.DeepEqual(def, got) {
				t.Fatal("invalid channel changed job")
			}
		} else if w.Code != http.StatusSeeOther || got.Params["channel"] != channel || got.Params["future-option"] != "keep" {
			t.Fatalf("channel save: %d %+v", w.Code, got)
		}
	}
}
