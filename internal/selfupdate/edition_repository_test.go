package selfupdate

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type releaseRoundTrip func(*http.Request) (*http.Response, error)

func (f releaseRoundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestGitHubEditionDiscovery(t *testing.T) {
	client := &http.Client{Transport: releaseRoundTrip(func(r *http.Request) (*http.Response, error) {
		if r.URL.String() != "https://api.github.com/repos/owner/repo/releases/latest" || r.Header.Get("Authorization") != "" {
			t.Fatalf("unexpected discovery request: %s", r.URL)
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"tag_name":"v1.0.0"}`)), Header: make(http.Header)}, nil
	})}
	repo := Repository{Kind: "github", URL: "https://github.com/owner/repo", Edition: "community"}
	for _, version := range []string{"", "v1.0.0"} {
		s, err := repo.resolve(context.Background(), version, client)
		if err != nil || s.ReleaseURL != "https://github.com/owner/repo/releases/download/v1.0.0/" || !s.GitHub || !s.EditionAssets || s.Edition != "community" {
			t.Fatalf("source: %+v, %v", s, err)
		}
	}
	for _, bad := range []Repository{
		{Kind: "github", URL: "https://github.com/owner/repo", Token: "private"},
		{Kind: "github", URL: "https://example.com/owner/repo"},
		{Kind: "gitea", URL: "https://example.com/owner/repo", Edition: "../home"},
	} {
		if _, err := bad.resolve(context.Background(), "v1.0.0", client); err == nil {
			t.Fatal("accepted invalid source")
		}
	}
}

func TestEditionAssetsAndSignedSelection(t *testing.T) {
	r := fixture(t)
	r.manifest.Schema = 2
	r.manifest.Edition = "home"
	r.manifest.CapabilityDigest = strings.Repeat("b", 64)
	r.manifest.SourceTree = strings.Repeat("c", 40)
	r.manifest.SchemaMin = "0001_init"
	r.manifest.SchemaMax = "0057_notification_suspension"
	r.publish(t)
	calls := 0
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		calls++
		if !strings.HasPrefix(req.URL.Path, "/gonetik-home-") {
			t.Errorf("unqualified asset: %s", req.URL.Path)
			http.NotFound(w, req)
			return
		}
		name := "gonetik-" + strings.TrimPrefix(req.URL.Path, "/gonetik-home-")
		data, err := os.ReadFile(filepath.Join(r.dir, name))
		if err != nil {
			http.NotFound(w, req)
			return
		}
		w.Write(data)
	}))
	defer server.Close()
	from := Identity{Product: "gonetik", Edition: "community", Version: "v0.8.0"}
	s := Source{ReleaseURL: server.URL, Edition: "home", EditionAssets: true}
	c, err := verifyForIdentity(context.Background(), r.state, s, "", "", from, false, true, r.public, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	os.Remove(c.File)
	if calls != 3 {
		t.Fatalf("expected manifest, signature and binary; got %d", calls)
	}
	// A valid signature for another edition must not change the operator's choice.
	s.EditionAssets = false
	s.Edition = "pro"
	if _, err = verifyForIdentity(context.Background(), r.state, s, r.dir, "", from, false, true, r.public, server.Client()); err == nil || !strings.Contains(err.Error(), "selected edition") {
		t.Fatalf("wrong edition accepted: %v", err)
	}
}

func TestGitHubRedirectBoundary(t *testing.T) {
	for _, raw := range []string{"https://release-assets.githubusercontent.com/file?signature=test", "https://github.com/owner/repo/file"} {
		u, _ := url.Parse(raw)
		r := &http.Request{URL: u, Header: http.Header{"Authorization": {"Bearer secret"}, "Cookie": {"secret"}}}
		if err := githubAssetRedirect(r, nil); err != nil {
			t.Fatal(err)
		}
		if r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" {
			t.Fatal("credentials forwarded")
		}
	}
	for _, raw := range []string{"http://release-assets.githubusercontent.com/file", "https://evil.example/file", "https://github.com:443/file", "https://user@github.com/file"} {
		u, _ := url.Parse(raw)
		if githubAssetRedirect(&http.Request{URL: u, Header: make(http.Header)}, nil) == nil {
			t.Fatalf("accepted redirect %s", raw)
		}
	}
}
