package webui

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/driver"
	"github.com/BlackVS/gonetik/internal/jobs"
	"github.com/BlackVS/gonetik/internal/releasefeed"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
	"github.com/go-chi/chi/v5"
)

type channelPreviewSession struct {
	driver.Session
	reads     int
	installed string
}

func (s *channelPreviewSession) Close() error { return nil }
func (s *channelPreviewSession) ReadUpdateState(context.Context) (driver.UpdateInfo, error) {
	s.reads++
	v := s.installed
	if v == "" {
		v = "7.25.2"
	}
	return driver.UpdateInfo{Installed: v, Channel: "stable"}, nil
}

type channelPreviewDialer struct{ s *channelPreviewSession }

func (d channelPreviewDialer) Dial(context.Context, domain.Device) (driver.Session, error) {
	return d.s, nil
}

func channelTransitionUI(t *testing.T) (http.Handler, *sqlite.Store, int64, *channelPreviewSession) {
	t.Helper()
	st, err := sqlite.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	id, err := st.CreateDevice(context.Background(), domain.Device{Name: "router", Address: "x"})
	if err != nil {
		t.Fatal(err)
	}
	s := &channelPreviewSession{}
	u := newUI(Config{Store: st, Engine: jobs.New(st, channelPreviewDialer{s}, nil, slog.New(slog.DiscardHandler), 1), Sessions: fakeSessions{}, RunDetached: func(string, func(context.Context)) {}})
	u.releaseLookup = func(context.Context, string) (releasefeed.Release, error) {
		return releasefeed.Release{Version: "7.24.7", Channel: "long-term", PublishedAt: time.Now(), FetchedAt: time.Now()}, nil
	}
	h := chi.NewRouter()
	h.Mount("/ui", u.routes())
	return h, st, id, s
}

func TestChannelTransitionConfirmationBindsObservedFacts(t *testing.T) {
	h, st, id, s := channelTransitionUI(t)
	post := func(path string, v url.Values) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", path, strings.NewReader(v.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("X-CSRF-Token", "csrf-test")
		r.Header.Set("HX-Request", "true")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	path := fmt.Sprintf("/ui/devices/%d/channel-transition", id)
	w := post(path, url.Values{"channel": {"long-term"}, "from_channel": {"testing"}, "from_version": {"9.9"}, "target": {"1.1"}})
	if w.Code != 200 || !strings.Contains(w.Body.String(), "DOWNGRADE") || !strings.Contains(w.Body.String(), "7.25.2 (stable)") || !strings.Contains(w.Body.String(), "7.24.7 (long-term)") {
		t.Fatalf("preview: %d %s", w.Code, w.Body.String())
	}
	camps, err := st.ListCampaigns(context.Background())
	if err != nil || len(camps) != 0 {
		t.Fatal("preview created a campaign", err)
	}
	_, rest, ok := strings.Cut(w.Body.String(), `name="intent" value="`)
	if !ok {
		t.Fatal("no confirmation")
	}
	intent, _, _ := strings.Cut(rest, `"`)
	w = post(path, url.Values{"intent": {intent}, "channel": {"development"}, "target": {"7.26beta8"}})
	if w.Header().Get("HX-Redirect") == "" {
		t.Fatalf("confirmation: %d %s", w.Code, w.Body.String())
	}
	camps, err = st.ListCampaigns(context.Background())
	if err != nil || len(camps) != 1 {
		t.Fatalf("campaigns %v %v", camps, err)
	}
	c := camps[0]
	if c.TransitionFromChannel != "stable" || c.TransitionFromVersion != "7.25.2" || c.TargetVersion != "7.24.7" || c.Channel != "long-term" {
		t.Fatalf("forged confirmation: %+v", c)
	}
	if s.reads != 1 {
		t.Fatalf("confirmation unexpectedly re-fetched preview: %d", s.reads)
	}
	if w = post(path, url.Values{"intent": {intent}}); w.Code < 400 {
		t.Fatal("intent replay accepted")
	}
	if w = post(fmt.Sprintf("/ui/devices/%d/update-check", id), url.Values{"channel": {"testing"}}); w.Code != 400 {
		t.Fatal("ordinary check accepted a channel switch")
	}
}

func TestChannelTransitionPrereleaseDowngradeWarning(t *testing.T) {
	for _, tc := range []struct {
		from, to  string
		downgrade bool
	}{
		{"7.24beta10", "7.24beta9", true}, {"7.24beta9", "7.24beta10", false},
		{"7.24rc10", "7.24rc9", true}, {"7.24rc9", "7.24rc10", false},
	} {
		t.Run(tc.from+"-"+tc.to, func(t *testing.T) {
			_, st, id, session := channelTransitionUI(t)
			session.installed = tc.from
			u := newUI(Config{Store: st, Engine: jobs.New(st, channelPreviewDialer{session}, nil, slog.New(slog.DiscardHandler), 1), Sessions: fakeSessions{}})
			u.releaseLookup = func(context.Context, string) (releasefeed.Release, error) {
				return releasefeed.Release{Version: tc.to, Channel: "testing", PublishedAt: time.Now(), FetchedAt: time.Now()}, nil
			}
			h := chi.NewRouter()
			h.Mount("/ui", u.routes())
			r := httptest.NewRequest("POST", fmt.Sprintf("/ui/devices/%d/channel-transition", id), strings.NewReader("channel=testing"))
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			r.Header.Set("X-CSRF-Token", "csrf-test")
			r.Header.Set("HX-Request", "true")
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != 200 || strings.Contains(w.Body.String(), "DOWNGRADE") != tc.downgrade {
				t.Fatalf("preview %d %s", w.Code, w.Body.String())
			}
		})
	}
}
