package webui

import (
	"context"
	"github.com/BlackVS/gonetik/internal/domain"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestConfigChecksReaderAndValidation(t *testing.T) {
	h, st := testUI(t)
	if _, err := st.CreateDevice(context.Background(), domain.Device{Name: "<script>alert(1)</script>", Address: "192.0.2.1"}); err != nil {
		t.Fatal(err)
	}
	reader := Handler(Config{Store: st, Sessions: readSessions{}})
	for _, path := range []string{"/security/config-checks?filter=all", "/security/config-checks/1"} {
		w := httptest.NewRecorder()
		reader.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		if w.Code != 200 || strings.Contains(w.Body.String(), "<script>alert(1)</script>") || strings.Contains(w.Body.String(), ">Check now</button>") {
			t.Fatalf("reader %s: %d %s", path, w.Code, w.Body.String())
		}
	}
	w := httptest.NewRecorder()
	req := httptest.NewRequest("POST", "/security/config-checks/1/run", strings.NewReader("csrf=csrf-test"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reader.ServeHTTP(w, req)
	if w.Code != http.StatusForbidden {
		t.Fatalf("reader queue: %d", w.Code)
	}
	for _, path := range []string{"/ui/security/config-checks?filter=invalid", "/ui/security/config-checks?q=" + strings.Repeat("x", 129)} {
		w = httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		if w.Code != 400 {
			t.Fatalf("invalid query: %d", w.Code)
		}
	}
	w = httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("POST", "/ui/security/config-checks/1/run", nil))
	if w.Code != http.StatusForbidden {
		t.Fatalf("missing CSRF: %d", w.Code)
	}
	counts, err := st.ConfigCheckCounts(context.Background(), time.Now())
	if err != nil || counts["unavailable"] != 1 {
		t.Fatalf("GET/denied action must not assess: %v %v", counts, err)
	}
}
