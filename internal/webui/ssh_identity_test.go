package webui

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"html"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
	"github.com/go-chi/chi/v5"
	"golang.org/x/crypto/ssh"
)

func seedSSHIdentity(t *testing.T, st *sqlite.Store) (domain.Device, ssh.PublicKey) {
	t.Helper()
	ctx := context.Background()
	id, err := st.CreateDevice(ctx, domain.Device{Name: "demo-router", Address: "192.0.2.1"})
	if err != nil {
		t.Fatal(err)
	}
	dev, _ := st.GetDevice(ctx, id)
	var next ssh.PublicKey
	for range 2 {
		p, _, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		next, err = ssh.NewPublicKey(p)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = st.ObserveHostKey(ctx, dev, next); err != nil {
			t.Fatal(err)
		}
	}
	return dev, next
}

func TestSSHIdentityGUIConfirmation(t *testing.T) {
	for _, stale := range []bool{false, true} {
		t.Run(fmt.Sprint(stale), func(t *testing.T) {
			h, st := testUI(t)
			ctx := context.Background()
			dev, key := seedSSHIdentity(t, st)
			page := fmt.Sprintf("/ui/devices/%d", dev.ID)
			path := page + "/trust-hostkey"
			c, _ := st.SSHIdentityChange(ctx, dev.ID)
			old, _ := st.KnownHostKey(ctx, dev.ID)
			get := httptest.NewRecorder()
			h.ServeHTTP(get, httptest.NewRequest("GET", page, nil))
			for _, text := range []string{"SSH identity changed", c.OldFingerprint, c.NewFingerprint, "Review and trust replacement key"} {
				if !strings.Contains(html.UnescapeString(get.Body.String()), text) {
					t.Fatalf("missing %s", text)
				}
			}
			reader := chi.NewRouter()
			reader.Mount("/ui", Handler(Config{Store: st, Sessions: readSessions{}}))
			readPage := httptest.NewRecorder()
			reader.ServeHTTP(readPage, httptest.NewRequest("GET", page, nil))
			if !strings.Contains(readPage.Body.String(), "SSH identity changed") || strings.Contains(readPage.Body.String(), "Review and trust replacement key") {
				t.Fatal("reader warning/action boundary is wrong")
			}
			form := url.Values{"csrf": {"csrf-test"}, "candidate": {c.Token}, "tab": {"update"}}
			if w := postAction(reader, path, form); w.Code != 403 {
				t.Fatal("reader can change trust")
			}
			bad := url.Values{"csrf": {"wrong"}, "candidate": {c.Token}}
			if w := postAction(h, path, bad); w.Code != 403 {
				t.Fatal("CSRF bypass")
			}
			w := postAction(h, path, form)
			if !strings.Contains(html.UnescapeString(w.Body.String()), c.NewFingerprint) || !strings.Contains(w.Body.String(), "independently verifying") {
				t.Fatal(w.Body.String())
			}
			if pin, _ := st.KnownHostKey(ctx, dev.ID); pin != old {
				t.Fatal("first click changes trust")
			}
			if stale {
				if err := st.SetDeviceAddress(ctx, dev.ID, "192.0.2.2", 22); err != nil {
					t.Fatal(err)
				}
			}
			result := confirmAction(t, h, path, w)
			if stale {
				if result.Code != 409 {
					t.Fatalf("stale status %d", result.Code)
				}
				if pin, _ := st.KnownHostKey(ctx, dev.ID); pin != old {
					t.Fatal("stale request changed pin")
				}
				return
			}
			if result.Code != 303 || !strings.Contains(result.Header().Get("Location"), "tab=update") {
				t.Fatalf("confirm: %d %s", result.Code, result.Body.String())
			}
			if pin, _ := st.KnownHostKey(ctx, dev.ID); pin != strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key))) {
				t.Fatal("wrong trusted key")
			}
			if replay := confirmAction(t, h, path, w); replay.Code == 303 {
				t.Fatal("replay accepted")
			}
		})
	}
}

func TestFleetUpdateLinkRejectsStaleAvailability(t *testing.T) {
	h, st := testUI(t)
	ctx := context.Background()
	id, err := st.CreateDevice(ctx, domain.Device{Name: "fixture", Address: "192.0.2.1"})
	if err != nil {
		t.Fatal(err)
	}
	for _, latest := range []string{"7.25.1", "7.25.2", "7.25.3"} {
		if err := st.RecordDeviceUpdateCheck(ctx, id, "7.25.2", latest, "stable", "", "", true); err != nil {
			t.Fatal(err)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", "/ui/devices", nil))
		if got := strings.Contains(w.Body.String(), ">Update</a>"); got != (latest == "7.25.3") {
			t.Fatalf("latest %s: update link = %v", latest, got)
		}
	}
}
