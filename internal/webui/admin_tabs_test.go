package webui

import (
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestAdminSections(t *testing.T) {
	h, _ := testUI(t)
	for _, tc := range []struct{ query, selected, present, absent string }{
		{"", "groups", "Device groups", "API tokens"},
		{"?tab=groups", "groups", "Device groups", "Retention policy"},
		{"?tab=access", "access", "API tokens", `class="admin-groups"`},
		{"?tab=backups", "backups", "Retention policy", "API tokens"},
		{"?tab=unknown", "groups", "Device groups", "Retention policy"},
	} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", "/ui/admin"+tc.query, nil))
		body := w.Body.String()
		if w.Code != 200 || !strings.Contains(body, tc.present) || strings.Contains(body, tc.absent) || !strings.Contains(body, `href="/ui/admin?tab=`+tc.selected+`" class="active" aria-current="page"`) {
			t.Fatalf("section %q: status=%d or incorrect section", tc.query, w.Code)
		}
	}
	form := url.Values{"csrf": {"csrf-test"}, "name": {"test-token"}}
	w := httptest.NewRecorder()
	r := httptest.NewRequest("POST", "/ui/admin/tokens", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	h.ServeHTTP(w, r)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "New token (shown once") || !strings.Contains(w.Body.String(), `href="/ui/admin?tab=access" class="active" aria-current="page"`) {
		t.Fatal("mint result did not stay in access section")
	}
	form = url.Values{"csrf": {"csrf-test"}}
	r = httptest.NewRequest("POST", "/ui/admin/tokens/test-token/revoke", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	w = confirmAction(t, h, r.URL.Path, w)
	if w.Code != 303 || w.Header().Get("Location") != "/ui/admin?tab=access" {
		t.Fatal("revoke did not return to access")
	}
}
