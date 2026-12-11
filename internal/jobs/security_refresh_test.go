package jobs

import (
	"context"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/BlackVS/gonetik/internal/securityfeed"
)

type securityTransport func(*http.Request) (*http.Response, error)

func (f securityTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestSecurityConcurrentRefreshWaitsForCompleteDiscovery(t *testing.T) {
	e, st := testEngine(t, &fakeDialer{fails: true}, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var mu sync.Mutex
	seen := make(map[string]int)
	nvdEntered, releaseNVD := make(chan struct{}), make(chan struct{})
	c := securityfeed.Client{HTTP: &http.Client{Transport: securityTransport(func(r *http.Request) (*http.Response, error) {
		mu.Lock()
		seen[r.URL.Host+r.URL.Path]++
		mu.Unlock()
		var body string
		switch {
		case r.URL.Host == "services.nvd.nist.gov":
			close(nvdEntered)
			select {
			case <-releaseNVD:
			case <-r.Context().Done():
				return nil, r.Context().Err()
			}
			body = `{"format":"NVD_CVE","version":"2.0","totalResults":1,"startIndex":0,"resultsPerPage":1,"vulnerabilities":[{"cve":{"id":"CVE-2026-10001","vulnStatus":"Analyzed","published":"2026-11-01T00:00:00Z","lastModified":"2026-11-01T00:00:00Z"}}]}`
		case strings.Contains(r.URL.Path, "cvelistV5"):
			body = `{"dataType":"CVE_RECORD","dataVersion":"5.1","cveMetadata":{"cveId":"CVE-2026-10001","state":"REJECTED","dateUpdated":"2026-11-01T00:00:00Z"}}`
		case strings.Contains(r.URL.Path, "kev-data"):
			body = `{"catalogVersion":"test","count":0,"vulnerabilities":[]}`
		default:
			body = `<rss version="2.0"><channel><title>Test</title><item><guid>notice</guid><title>Notice</title><link>https://example.org/notice</link><pubDate>Thu, 26 Nov 2026 12:00:00 GMT</pubDate><description>Public context</description></item></channel></rss>`
		}
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
	})}}
	results := make(chan error, 4)
	go func() { results <- e.refreshSecuritySources(ctx, false, c) }()
	select {
	case <-nvdEntered:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	for i := 0; i < 3; i++ {
		go func() { results <- e.refreshSecuritySources(ctx, false, c) }()
	}
	select {
	case err := <-results:
		t.Fatalf("assessment escaped an unfinished refresh: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	close(releaseNVD)
	for i := 0; i < 4; i++ {
		if err := <-results; err != nil {
			t.Fatal(err)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if len(seen) != 5 {
		t.Fatalf("expected all five sources, got %v", seen)
	}
	for path, n := range seen {
		if n != 1 {
			t.Fatalf("duplicate fetch %s: %d", path, n)
		}
	}
	rows, err := st.SecurityFeeds(ctx)
	if err != nil || len(rows) != 5 {
		t.Fatalf("snapshots: %d, %v", len(rows), err)
	}
	for _, row := range rows {
		if row.LastError != "" || len(row.Snapshot) == 0 {
			t.Fatalf("incomplete source: %+v", row)
		}
	}
}
