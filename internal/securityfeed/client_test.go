package securityfeed

import (
	"context"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
)

type transportFunc func(*http.Request) (*http.Response, error)

func (f transportFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestClientDoesNotFetchReferenceURLs(t *testing.T) {
	requests := 0
	c := Client{HTTP: &http.Client{Transport: transportFunc(func(r *http.Request) (*http.Response, error) {
		requests++
		if r.URL.String() != MikroTikSecurityURL {
			t.Fatalf("unexpected request: %s", r.URL)
		}
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(document(testItem))), Request: r}, nil
	})}}
	if _, err := c.SecurityRSS(context.Background()); err != nil {
		t.Fatal(err)
	}
	if requests != 1 {
		t.Fatalf("followed reference links: %d", requests)
	}
}

func TestClientRefusesCrossHostRedirect(t *testing.T) {
	requests := 0
	c := Client{HTTP: &http.Client{Transport: transportFunc(func(r *http.Request) (*http.Response, error) {
		requests++
		return &http.Response{StatusCode: 302, Header: http.Header{"Location": []string{"https://127.0.0.1/private"}}, Body: io.NopCloser(strings.NewReader("")), Request: r}, nil
	})}}
	if _, err := c.SecurityRSS(context.Background()); err == nil {
		t.Fatal("redirect accepted")
	}
	if requests != 1 {
		t.Fatal("contacted redirect target")
	}
}

// This opt-in source contract probe is never part of ordinary CI. It reads
// public feeds only and neither contacts routers nor sends notifications.
func TestLivePublicFeedContracts(t *testing.T) {
	if os.Getenv("GONETIK_SECURITY_FEED_PROBE") != "1" {
		t.Skip("public network probe is opt-in")
	}
	c := Client{}
	t.Run("changelog-rss", func(t *testing.T) {
		s, err := c.ChangelogRSS(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if len(s.Records) == 0 || s.Records[0].Description == "" {
			t.Fatal("release notes missing")
		}
		t.Logf("Release notes: %d", len(s.Records))
	})
	t.Run("security-rss", func(t *testing.T) {
		s, err := c.SecurityRSS(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("RSS observations: %d", len(s.Records))
	})
	t.Run("nvd", func(t *testing.T) {
		s, err := c.NVD(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("NVD observations: %d", len(s.Records))
	})
	t.Run("kev", func(t *testing.T) {
		s, err := c.KEV(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("KEV identifiers: %d", len(s))
	})
	t.Run("cve-program", func(t *testing.T) {
		s, err := c.NVD(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		var ids []string
		for _, rec := range s.Records {
			ids = append(ids, rec.ID)
		}
		out, err := c.CVEProgram(context.Background(), ids)
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("CVE Program observations: %d", len(out.Records))
	})
}
