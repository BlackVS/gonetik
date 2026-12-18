package webui

import (
	"context"
	"github.com/BlackVS/gonetik/internal/selfupdate"
	"github.com/go-chi/chi/v5"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func tlsUI(t *testing.T) (http.Handler, *atomic.Int32, *selfupdate.TLSPreview) {
	t.Helper()
	_, store := testUI(t)
	server := httptest.NewTLSServer(http.NotFoundHandler())
	defer server.Close()
	leaf := server.Certificate().Raw
	current := selfupdate.TLSPreview{DER: leaf}.Info()
	p := &selfupdate.TLSPreview{ID: "test-identity", URL: "https://example.com", Current: current.SHA256, DER: leaf, Until: time.Now().Add(time.Minute)}
	var calls atomic.Int32
	u := newUI(Config{Store: store, Sessions: fakeSessions{}, ExternalURL: p.URL, HostExternalURL: p.URL, ServerLeaf: leaf, TLSCall: func(_ context.Context, id string) (selfupdate.TLSPreview, error) {
		if id != "" {
			calls.Add(1)
		}
		return *p, nil
	}})
	r := chi.NewRouter()
	r.Mount("/ui", u.routes())
	return r, &calls, p
}

func TestTLSConfirmation(t *testing.T) {
	h, calls, p := tlsUI(t)
	path := "/ui/admin/tls/confirm"
	form := url.Values{"csrf": {"csrf-test"}, "preview": {p.ID}}
	preview := postAction(h, path, form)
	if !strings.Contains(preview.Body.String(), p.Current) || calls.Load() != 0 {
		t.Fatal("missing preview or premature confirmation")
	}
	p.ID = "other"
	if confirmAction(t, h, path, preview).Code != 409 || calls.Load() != 0 {
		t.Fatal("accepted a changed certificate")
	}
	form.Set("preview", p.ID)
	preview = postAction(h, path, form)
	if !strings.Contains(confirmAction(t, h, path, preview).Body.String(), "replacement requested") || calls.Load() != 1 {
		t.Fatal("missing confirmation")
	}
	confirmAction(t, h, path, preview)
	if calls.Load() != 1 {
		t.Fatal("replayed confirmation")
	}
	p.Until = time.Now().Add(-time.Minute)
	if postAction(h, path, form).Code != 409 {
		t.Fatal("accepted expired request")
	}
}

func TestTLSRenewalMarker(t *testing.T) {
	for _, ch := range []string{"http-01", "dns-01"} {
		for _, tc := range []struct {
			mode, marker  string
			managed, temp bool
		}{
			{"Self-signed", "abc " + ch + " temporary", true, true},
			{"Self-signed", "xyz " + ch + " temporary", false, false},
			{"Self-signed", "abc " + ch, false, false},
			{"Supplied", "abc " + ch + " temporary", false, false},
			{"Supplied", "abc " + ch, true, false},
		} {
			d := instanceData{}
			d.CurrentTLS.SHA256 = "abc"
			d.CurrentTLS.Mode = tc.mode
			d.applyRenewalMarker(tc.marker)
			if (d.ManagedTLS == ch) != tc.managed || d.TemporaryTLS != tc.temp || tc.temp && !strings.Contains(d.CurrentTLS.Mode, "Temporary") {
				t.Fatal(tc)
			}
		}
	}
}
