package selfupdate

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestRepositoryDiscoveryIsNotTrust(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/repos/owner/repo/releases/latest" || r.Header.Get("Authorization") != "Bearer private" {
			http.Error(w, "bad request", 400)
			return
		}
		w.Write([]byte(`{"tag_name":"v0.9.0","draft":false,"prerelease":false}`))
	}))
	defer server.Close()
	repo := Repository{Kind: "gitea", URL: server.URL + "/owner/repo", Token: "private"}
	for _, version := range []string{"", "v0.9.0"} {
		source, err := repo.resolve(context.Background(), version, server.Client())
		if err != nil {
			t.Fatal(err)
		}
		if source.ReleaseURL != server.URL+"/owner/repo/releases/download/v0.9.0/" || source.Token != "private" {
			t.Fatalf("wrong source: %s", source.ReleaseURL)
		}
	}
	// Discovery can locate files, but the verifier still fails closed without
	// the embedded key even when a forge has claimed this is a published release.
	if _, err := Verify(context.Background(), t.TempDir(), Source{ReleaseURL: server.URL}, "", "", "v0.8.1", nil); err == nil {
		t.Fatal("discovery replaced signature trust")
	}
}
