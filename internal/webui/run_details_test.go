package webui

import (
	"context"
	"fmt"
	"html"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
	"github.com/go-chi/chi/v5"
)

func seedFailedRun(t *testing.T, st *sqlite.Store, message string) int64 {
	t.Helper()
	ctx := context.Background()
	dev, err := st.CreateDevice(ctx, domain.Device{Name: "diagnostic-router", Address: "192.0.2.1"})
	if err != nil {
		t.Fatal(err)
	}
	id, _, err := st.EnqueueRun(ctx, domain.JobBinaryBackup, dev, 0)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := st.MarkRunning(ctx, id); err != nil || !ok {
		t.Fatalf("start: %v %v", ok, err)
	}
	if err := st.FinishRun(ctx, id, domain.JobFailed, "private output omitted", message); err != nil {
		t.Fatal(err)
	}
	return id
}

func TestRunDetailsAccessAndHistory(t *testing.T) {
	admin, st := testUI(t)
	message := "backup save: not enough permissions (9)\r\n<script>alert('unsafe')</script>"
	id := seedFailedRun(t, st, message)
	reader := chi.NewRouter()
	reader.Mount("/ui", Handler(Config{Store: st, Sessions: readSessions{}, Logger: slog.New(slog.DiscardHandler)}))
	get := func(h http.Handler, path string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		return w
	}
	path := fmt.Sprintf("/ui/jobs/runs/%d", id)
	w := get(admin, path)
	if w.Code != 200 || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("details: %d %s", w.Code, w.Body.String())
	}
	for _, want := range []string{html.EscapeString(message), "Attempts started", "Last started", "Finished", "diagnostic-router", fmt.Sprintf("/ui/jobs?run=%d", id)} {
		if !strings.Contains(w.Body.String(), want) {
			t.Errorf("missing %q", want)
		}
	}
	if strings.Contains(w.Body.String(), "<script>alert") || strings.Contains(w.Body.String(), "private output omitted") {
		t.Fatal("unsafe or out-of-scope body exposed")
	}
	for _, hx := range []bool{false, true} {
		req := httptest.NewRequest("GET", path, nil)
		if hx {
			req.Header.Set("HX-Request", "true")
		}
		w = httptest.NewRecorder()
		reader.ServeHTTP(w, req)
		if w.Code != 403 || strings.Contains(w.Body.String(), "not enough permissions") {
			t.Fatal("reader received diagnostic")
		}
	}

	for _, url := range []string{"/ui/", "/ui/jobs", "/ui/runs-fragment", "/ui/runs-fragment?page=1"} {
		for _, v := range []struct {
			h     http.Handler
			admin bool
		}{{admin, true}, {reader, false}} {
			w = get(v.h, url)
			if w.Code != 200 {
				t.Fatalf("list %s: %d", url, w.Code)
			}
			if strings.Contains(w.Body.String(), path) != v.admin {
				t.Fatalf("wrong details link visibility: %s admin=%v", url, v.admin)
			}
			if strings.Contains(w.Body.String(), "not enough permissions") {
				t.Fatal("error body in list")
			}
		}
	}
	for _, v := range []struct {
		suffix string
		code   int
	}{{"99999", 404}, {"0", 400}, {"-1", 400}, {"bad", 400}} {
		if w := get(admin, "/ui/jobs/runs/"+v.suffix); w.Code != v.code {
			t.Errorf("id %s: %d", v.suffix, w.Code)
		}
	}
	// The details back-link locates the same run after it leaves the first page.
	for i := 0; i < runsPageSize; i++ {
		run, err := st.RunByID(context.Background(), id)
		if err != nil {
			t.Fatal(err)
		}
		n, _, err := st.EnqueueRun(context.Background(), domain.JobFacts, run.DeviceID, 0)
		if err != nil {
			t.Fatal(err)
		}
		if err = st.FinishRun(context.Background(), n, domain.JobSucceeded, "", ""); err != nil {
			t.Fatal(err)
		}
	}
	w = get(admin, fmt.Sprintf("/ui/jobs?run=%d", id))
	if w.Code != 303 || w.Header().Get("Location") != fmt.Sprintf("/ui/jobs?page=2#run-%d", id) {
		t.Fatalf("history redirect: %d %s", w.Code, w.Header().Get("Location"))
	}
}

func TestRunDetailsRetryTimestamps(t *testing.T) {
	h, st := testUI(t)
	ctx := context.Background()
	dev, err := st.CreateDevice(ctx, domain.Device{Name: "retry-router", Address: "192.0.2.2"})
	if err != nil {
		t.Fatal(err)
	}
	id, _, err := st.EnqueueRun(ctx, domain.JobBinaryBackup, dev, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = st.MarkRunning(ctx, id); err != nil {
		t.Fatal(err)
	}
	if err = st.RequeueForRetry(ctx, id, time.Now().Add(time.Minute), "temporarily unreachable"); err != nil {
		t.Fatal(err)
	}
	get := func() string {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", fmt.Sprintf("/ui/jobs/runs/%d", id), nil))
		if w.Code != 200 {
			t.Fatalf("details: %d", w.Code)
		}
		return w.Body.String()
	}
	body := get()
	if !strings.Contains(body, "Next retry") || !strings.Contains(body, "No start time recorded") || strings.Contains(body, "Not started") {
		t.Fatal("retry does not describe retained timestamps accurately")
	}
	if _, err = st.MarkRunning(ctx, id); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(get(), "Next retry") {
		t.Fatal("running run shows a stale retry deadline")
	}
	if err = st.FinishRun(ctx, id, domain.JobSucceeded, "", ""); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(get(), "Next retry") {
		t.Fatal("finished run shows a stale retry deadline")
	}
}
