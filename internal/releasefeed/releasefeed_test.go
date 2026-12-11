package releasefeed

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

func feed(title string) string {
	return `<rss><channel><item><title>` + title + `</title><pubDate>Mon, 23 Nov 2026 08:30:06 +0000</pubDate></item></channel></rss>`
}

func TestChannelAnnouncements(t *testing.T) {
	for _, tc := range []struct{ channel, version string }{{"stable", "7.25.2"}, {"long-term", "7.24.7"}, {"testing", "7.25rc3"}, {"development", "7.26beta8"}} {
		t.Run(tc.channel, func(t *testing.T) {
			now := time.Now()
			got, err := Parse(strings.NewReader(feed("RouterOS "+tc.version+" ["+tc.channel+"]")), tc.channel, now)
			if err != nil || got.Version != tc.version || got.Channel != tc.channel || !got.FetchedAt.Equal(now) || got.PublishedAt.IsZero() {
				t.Fatalf("%+v %v", got, err)
			}
		})
	}
}

func TestRefuseAmbiguousAnnouncements(t *testing.T) {
	for _, body := range []string{`<html/>`, `<rss><channel/></rss>`, feed("RouterOS 7.25.2 [testing]"), feed("RouterOS 7.25.2 [stable] extra"), strings.Replace(feed("RouterOS 7.25.2 [stable]"), "Mon, 23 Nov 2026 08:30:06 +0000", "unknown", 1), strings.Repeat("x", maxFeedBytes+1), strings.Replace(feed("RouterOS 7.25.2 [stable]"), "</channel>", "<item><title>RouterOS 7.24.7 [stable]</title></item></channel>", 1)} {
		if _, err := Parse(strings.NewReader(body), "stable", time.Now()); err == nil {
			t.Fatal("accepted invalid or ambiguous feed")
		}
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestFetchBoundary(t *testing.T) {
	calls := 0
	c := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.URL.String() != "https://cdn.mikrotik.com/routeros/latest-stable.rss" {
			t.Fatalf("unexpected request %s", r.URL)
		}
		if _, ok := r.Context().Deadline(); !ok {
			t.Fatal("missing deadline")
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(feed("RouterOS 7.25.2 [stable]"))), Header: make(http.Header), Request: r}, nil
	})}
	if _, err := Latest(context.Background(), "stable", c); err != nil {
		t.Fatal(err)
	}
	if _, err := Latest(context.Background(), "../../private", c); err == nil {
		t.Fatal("accepted arbitrary channel")
	}
	if calls != 1 {
		t.Fatalf("requests %d", calls)
	}
	c.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 302, Header: http.Header{"Location": []string{"https://example.org/private"}}, Body: io.NopCloser(strings.NewReader("")), Request: r}, nil
	})
	if _, err := Latest(context.Background(), "stable", c); err == nil {
		t.Fatal("accepted cross-origin redirect")
	}
	c.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) { return nil, fmt.Errorf("offline") })
	if _, err := Latest(context.Background(), "stable", c); err == nil {
		t.Fatal("hid unavailable feed")
	}
}
