package webui

import (
	"context"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
	"github.com/go-chi/chi/v5"
)

func TestDeviceHost(t *testing.T) {
	label := strings.Repeat("a", 63)
	max := strings.Repeat(label+".", 3) + label[:61]
	for _, s := range []string{"192.0.2.25", "2001:db8::1", "r", "edge-1.example.", "TEST.lan", max} {
		if !validDeviceHost(s) {
			t.Errorf("rejected %q", s)
		}
	}
	for _, s := range []string{"", "1.2.3", "256.0.0.1", "010.1.1.1", "r..example", "r..", "-r", "r-", "[::1]", "fe80::123%eth0", "user@host", "ssh://host", "host:22", "a b", "a_", "☃", label + "a.org", max + "a"} {
		if validDeviceHost(s) {
			t.Errorf("accepted %q", s)
		}
	}
}

func TestDeviceEndpointEdit(t *testing.T) {
	for _, pinned := range []bool{false, true} {
		ctx := context.Background()
		h, st := testUI(t)
		if pinned {
			seedSSHIdentity(t, st)
		} else {
			cred, err := st.CreateCredential(ctx, "test", "backup", []byte("fixture"))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := st.CreateDevice(ctx, domain.Device{Name: "typo", Address: "192.0.2.5", CredentialID: cred}); err != nil {
				t.Fatal(err)
			}
		}
		old, err := st.GetDevice(ctx, 1)
		if err != nil {
			t.Fatal(err)
		}
		pin, _ := st.KnownHostKey(ctx, 1)
		if (pin != "") != pinned {
			t.Fatal("unexpected seed")
		}
		snap, err := st.InsertSnapshot(ctx, domain.ConfigSnapshot{DeviceID: 1, Reason: "manual"}, []byte{1}, []byte{1})
		if err != nil {
			t.Fatal(err)
		}
		reader := chi.NewRouter()
		reader.Mount("/ui", Handler(Config{Store: st, Sessions: readSessions{}}))
		w := httptest.NewRecorder()
		reader.ServeHTTP(w, httptest.NewRequest("GET", "/ui/devices/1", nil))
		if w.Code != 200 || strings.Contains(w.Body.String(), "edit-endpoint") {
			t.Fatal("reader edit control")
		}
		path := "/ui/devices/1/edit"
		version := (deviceDetail{Device: old}).EndpointVersion()
		form := func() url.Values {
			return url.Values{"csrf": {"csrf-test"}, "address": {" 2001:db8::1 "}, "port": {"00022"}, "endpoint_version": {version}}
		}
		if postAction(reader, path, form()).Code != 403 {
			t.Fatal("reader write")
		}
		for _, field := range []string{"port", "address", "endpoint_version"} {
			f := form()
			f.Add(field, f.Get(field))
			if postAction(h, path, f).Code != 400 {
				t.Fatal("duplicate", field)
			}
			f.Del(field)
			if postAction(h, path+"?"+field+"=1", f).Code != 400 {
				t.Fatal("missing", field)
			}
		}
		for _, port := range []string{"", "0", "000000", "65536", "-1", "+2", "22.0", " 22", "bad"} {
			f := form()
			f.Set("port", port)
			if postAction(h, path, f).Code != 400 {
				t.Fatal("bad port", port)
			}
		}
		for key, val := range map[string]string{"address": "host:22", "tags": "wrong", "csrf": "bad", "endpoint_version": "old"} {
			f := form()
			f.Set(key, val)
			if postAction(h, path, f).Code < 400 {
				t.Fatal("accepted", key)
			}
		}
		for _, port := range []string{"00022", "1", "65535"} {
			f := form()
			f.Set("port", port)
			if w := postAction(h, path, f); w.Code != 303 {
				t.Fatalf("save: %d %s", w.Code, w.Body.String())
			}
			if postAction(h, path, f).Code != 409 {
				t.Fatal("stale edit")
			}
			dev, err := st.GetDevice(ctx, 1)
			if err != nil || dev.InstanceID != old.InstanceID || dev.CredentialID != old.CredentialID || dev.Address != "2001:db8::1" || dev.Port != map[string]int{"00022": 22, "1": 1, "65535": 65535}[port] {
				t.Fatal("device state")
			}
			version = (deviceDetail{Device: dev}).EndpointVersion()
		}
		if got, err := st.KnownHostKey(ctx, 1); err != nil || got != pin {
			t.Fatal("pin changed")
		}
		if got, _, err := st.LatestSnapshotMeta(ctx, 1); err != nil || got != snap {
			t.Fatal("history lost")
		}
		if audit, err := st.ListAudit(ctx, sqlite.AuditFilter{Action: "device.set-address", DeviceID: 1}); err != nil || len(audit) != 3 || audit[0].Actor == "" || !audit[0].Mutating {
			t.Fatalf("audit: %v %v", audit, err)
		}
		if err := st.EditDeviceEndpoint(ctx, old, "stale", 22, "admin"); err == nil {
			t.Fatal("stale store write")
		}
	}
}
