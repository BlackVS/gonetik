package webui

import (
	"context"
	"fmt"
	"html"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
)

func TestBackupSetupRequiresAdmin(t *testing.T) {
	_, st := testUI(t)
	root := chi.NewRouter()
	root.Mount("/ui", Handler(Config{Store: st, Sessions: readSessions{}, Logger: slog.New(slog.DiscardHandler)}))
	for _, method := range []string{"GET", "POST"} {
		r := httptest.NewRequest(method, "/ui/devices/1/setup", strings.NewReader("csrf=csrf-test&from=192.0.2.1%2F32"))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		root.ServeHTTP(w, r)
		if w.Code != 403 {
			t.Fatalf("%s allowed reader: %d", method, w.Code)
		}
	}
}

func TestBackupSetupFromGeneratedKey(t *testing.T) {
	h, st := userUI(t, time.Now())
	post := func(path string, form url.Values) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", path, strings.NewReader(form.Encode()))
		r = r.WithContext(context.WithValue(r.Context(), http.LocalAddrContextKey, &net.TCPAddr{IP: net.ParseIP("192.0.2.10"), Port: 9443}))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	form := url.Values{"csrf": {"csrf-test"}, "name": {"new-router"}, "address": {"192.0.2.1"}, "username": {"gonetik-backup"}, "generate_key": {"1"}}
	w := post("/ui/devices", form)
	if w.Code != http.StatusSeeOther {
		t.Fatalf("create: %d %s", w.Code, w.Body.String())
	}
	dev, err := st.DeviceByName(context.Background(), "new-router")
	if err != nil || dev.CredentialID == 0 {
		t.Fatalf("device/key not stored: %v", err)
	}
	path := fmt.Sprintf("/ui/devices/%d/setup", dev.ID)
	if !strings.Contains(w.Header().Get("Location"), path) {
		t.Fatal("missing setup redirect")
	}
	for _, tc := range []struct{ query, want string }{{"", "192.0.2.10/32"}, {"?from=198.51.100.8%2F32", "198.51.100.8/32"}, {"?from=", ""}} {
		r := httptest.NewRequest("GET", path+tc.query, nil)
		r = r.WithContext(context.WithValue(r.Context(), http.LocalAddrContextKey, &net.TCPAddr{IP: net.ParseIP("192.0.2.10"), Port: 9443}))
		page := httptest.NewRecorder()
		h.ServeHTTP(page, r)
		if page.Code != 200 || !strings.Contains(page.Body.String(), `name="from" value="`+tc.want+`"`) {
			t.Fatalf("source suggestion: %d %s", page.Code, page.Body.String())
		}
	}
	if empty := post(path, url.Values{"csrf": {"csrf-test"}, "from": {""}}); empty.Code != 400 {
		t.Fatal("empty POST silently used the suggestion")
	}
	form = url.Values{"csrf": {"csrf-test"}, "from": {"192.0.2.10/32"}}
	preview := post(path, form)
	if preview.Code != 200 || !strings.Contains(preview.Body.String(), "setup-script") {
		t.Fatalf("preview: %d %s", preview.Code, preview.Body.String())
	}
	form.Set("download", "1")
	download := post(path, form)
	if download.Code != 200 || !strings.Contains(download.Header().Get("Content-Disposition"), "attachment;") {
		t.Fatal("missing download")
	}
	if !strings.Contains(html.UnescapeString(preview.Body.String()), download.Body.String()) {
		t.Fatal("download differs from preview")
	}
	if strings.Contains(download.Body.String(), "PRIVATE KEY") || strings.Contains(preview.Body.String(), "PRIVATE KEY") {
		t.Fatal("private key exposed")
	}
	for _, profile := range []string{"", "backup-binary"} {
		form.Del("download")
		form.Set("profile", profile)
		preview = post(path, form)
		form.Set("download", "1")
		download = post(path, form)
		if preview.Code != 200 || download.Code != 200 || !strings.Contains(html.UnescapeString(preview.Body.String()), download.Body.String()) {
			t.Fatal("preview/download mismatch")
		}
		if strings.Contains(preview.Body.String(), `name="profile"`) || !strings.Contains(preview.Body.String(), "Provision for Gonetik") {
			t.Fatal("obsolete profile selection or heading")
		}
		for _, want := range []string{`/user group add name="gonetik-backup"`, `group="gonetik-backup"`, "policy=ssh,read,write,sensitive,policy,test,ftp"} {
			if !strings.Contains(download.Body.String(), want) {
				t.Fatalf("missing %s", want)
			}
		}
		if !strings.Contains(download.Header().Get("Content-Disposition"), "gonetik-provision-") {
			t.Fatal("wrong filename")
		}
	}
	for _, profile := range []string{"management", "backup", "unknown"} {
		form.Set("profile", profile)
		if got := post(path, form); got.Code != 400 {
			t.Fatal("accepted stale or unsupported profile")
		}
	}
	form.Del("profile")
	form.Set("allow_reboot", "1")
	form.Set("download", "1")
	withUpdates := post(path, form)
	if withUpdates.Code != 200 || !strings.Contains(withUpdates.Body.String(), "policy=ssh,read,write,sensitive,policy,test,ftp,reboot") {
		t.Fatal("explicit update access did not include reboot permission")
	}
	form.Del("allow_reboot")
	form.Del("csrf")
	if got := post(path, form); got.Code != 403 {
		t.Fatalf("missing CSRF accepted: %d", got.Code)
	}
	form.Set("csrf", "csrf-test")
	form.Set("from", "0.0.0.0/0")
	if got := post(path, form); got.Code != 400 {
		t.Fatalf("unrestricted setup accepted: %d", got.Code)
	}
}

func TestProvisionSourceDefault(t *testing.T) {
	for _, tc := range []struct{ local, want string }{
		{"192.0.2.10:9443", "192.0.2.10/32"},
		{"[2001:db8::10]:9443", "2001:db8::10/128"},
		{"[::ffff:192.0.2.10]:9443", "192.0.2.10/32"},
		{"127.0.0.1:9443", ""}, {"[::1]:9443", ""},
		{"0.0.0.0:9443", ""}, {"[::]:9443", ""},
		{"224.0.0.1:9443", ""}, {"[fe80::1%eth0]:9443", ""},
		{"", ""},
	} {
		t.Run(tc.local, func(t *testing.T) {
			r := httptest.NewRequest("GET", "https://198.51.100.99/ui/devices/1/setup", nil)
			r.RemoteAddr = "203.0.113.22:4567"
			r.Header.Set("X-Forwarded-Host", "198.51.100.88")
			r.Header.Set("X-Forwarded-For", "203.0.113.33")
			if tc.local != "" {
				addr, err := net.ResolveTCPAddr("tcp", tc.local)
				if err != nil {
					t.Fatal(err)
				}
				r = r.WithContext(context.WithValue(r.Context(), http.LocalAddrContextKey, addr))
			}
			if got := provisionSourceDefault(r); got != tc.want {
				t.Fatalf("got %q want %q", got, tc.want)
			}
		})
	}
}
