package webui

import (
	"context"
	"github.com/go-chi/chi/v5"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestInstanceURLSaveKeepsActiveOrigin(t *testing.T) {
	_, st := testUI(t)
	root := func(s Sessions, managed bool) http.Handler {
		r := chi.NewRouter()
		r.Mount("/ui", Handler(Config{Store: st, Sessions: s, Logger: slog.New(slog.DiscardHandler), ExternalURL: "https://active.example", HostExternalURL: "https://host.example", ExternalURLManaged: managed}))
		return r
	}
	h := root(fakeSessions{}, false)
	form := url.Values{"csrf": {"csrf-test"}, "revision": {"0"}, "public_url": {"https://next.example"}, "acknowledge": {"1"}}
	post := func(h http.Handler) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		r := httptest.NewRequest("POST", "/ui/admin/instance", strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("HX-Request", "true")
		h.ServeHTTP(w, r)
		return w
	}
	for _, h := range []http.Handler{root(readSessions{}, false), root(fakeSessions{}, true)} {
		if w := post(h); w.Code != 403 {
			t.Fatalf("permission: %d", w.Code)
		}
	}
	form.Del("acknowledge")
	if w := post(h); w.Code != 400 {
		t.Fatalf("ack: %d", w.Code)
	}
	form.Set("acknowledge", "1")
	form.Set("csrf", "bad")
	if w := post(h); w.Code != 403 {
		t.Fatalf("csrf: %d", w.Code)
	}
	form.Set("csrf", "csrf-test")
	if w := post(h); w.Code != 200 || w.Header().Get("HX-Redirect") == "" {
		t.Fatalf("save: %d %s", w.Code, w.Body.String())
	}
	if w := post(h); w.Code != 409 {
		t.Fatalf("stale: %d", w.Code)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/ui/admin?tab=instance", nil))
	for _, want := range []string{`id="instance-active-url">https://active.example`, `id="instance-next-url">https://next.example`, "Restart required"} {
		if !strings.Contains(w.Body.String(), want) {
			t.Fatalf("missing %s: %s", want, w.Body.String())
		}
	}
	v, err := st.GetInstanceURL(context.Background())
	if err != nil || v.PublicURL != "https://next.example" || v.Revision != 1 {
		t.Fatalf("saved %+v %v", v, err)
	}
	w = httptest.NewRecorder()
	root(readSessions{}, false).ServeHTTP(w, httptest.NewRequest("GET", "/ui/admin?tab=instance", nil))
	if w.Code != 403 {
		t.Fatalf("reader GET: %d", w.Code)
	}
}
