package webui

import (
	"context"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/BlackVS/gonetik/internal/domain"
)

func TestSamePageActionPreservesContext(t *testing.T) {
	h, st := testUI(t)
	id, err := st.CreateDevice(context.Background(), domain.Device{Name: "fixture", Address: "x"})
	if err != nil || id != 1 {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		current string
		want    bool
	}{{"http://example.com/ui/devices/1?tab=wireguard&page=3", true}, {"http://other.example/ui/devices/1?tab=wireguard", false}, {"http://example.com/ui/devices/2?tab=wireguard", false}} {
		form := url.Values{"csrf": {"csrf-test"}}
		r := httptest.NewRequest("POST", "http://example.com/ui/devices/1/groups", strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("HX-Request", "true")
		r.Header.Set("HX-Current-URL", tc.current)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		target := w.Header().Get("HX-Redirect")
		if strings.Contains(target, "tab=wireguard") != tc.want {
			t.Fatalf("context %q -> %q code=%d body=%s", tc.current, target, w.Code, w.Body.String())
		}
	}
}
