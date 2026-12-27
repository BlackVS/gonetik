//go:build !gonetik_pro || gonetik_bridge

package api

import (
	"net/http/httptest"
	"testing"
)

func TestEventsAbsent(t *testing.T) {
	s, st := newTestServer(t)
	h := s.Handler()
	for _, path := range []string{"/api/v1/devices/1/events/query", "/ui/devices/1/events", "/ui/admin/tokens/events"} {
		req := httptest.NewRequest("POST", path, nil)
		req.Header.Set("Authorization", "Bearer "+mintToken(t, st, []string{"admin"}))
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != 404 && w.Code != 405 {
			t.Fatalf("%s: %d", path, w.Code)
		}
	}
}
