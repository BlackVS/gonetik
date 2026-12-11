package webui

import (
	"context"
	"fmt"
	"github.com/go-chi/chi/v5"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/BlackVS/gonetik/internal/domain"
)

func TestBackupDeleteRequiresConfirmationAndOwner(t *testing.T) {
	for _, kind := range []string{"snapshots", "binary-backups"} {
		t.Run(kind, func(t *testing.T) {
			h, st := testUI(t)
			ctx := context.Background()
			dev, err := st.CreateDevice(ctx, domain.Device{Name: "router", Address: "192.0.2.1"})
			if err != nil {
				t.Fatal(err)
			}
			other, err := st.CreateDevice(ctx, domain.Device{Name: "other", Address: "192.0.2.2"})
			if err != nil {
				t.Fatal(err)
			}
			var id int64
			if kind == "snapshots" {
				id, err = st.InsertSnapshot(ctx, domain.ConfigSnapshot{DeviceID: dev}, []byte{1}, []byte{2})
			} else {
				id, err = st.InsertBinaryBackup(ctx, domain.BinaryBackup{DeviceID: dev, BlobID: "fixture"}, "", nil)
			}
			if err != nil {
				t.Fatal(err)
			}
			path := fmt.Sprintf("/ui/devices/%d/%s/%d/delete", dev, kind, id)
			reader := chi.NewRouter()
			reader.Mount("/ui", Handler(Config{Store: st, Sessions: readSessions{}}))
			if w := postAction(reader, path, url.Values{"csrf": {"csrf-test"}}); w.Code != 403 {
				t.Fatalf("reader deletion: %d", w.Code)
			}
			wrong := fmt.Sprintf("/ui/devices/%d/%s/%d/delete", other, kind, id)
			if w := postAction(h, wrong, url.Values{"csrf": {"csrf-test"}}); w.Code != 404 {
				t.Fatalf("wrong owner %d", w.Code)
			}
			if w := postAction(h, path, url.Values{"csrf": {"wrong"}}); w.Code != 403 {
				t.Fatalf("csrf %d", w.Code)
			}
			w := postAction(h, path, url.Values{"csrf": {"csrf-test"}})
			if !strings.Contains(w.Body.String(), "Permanently delete") || !strings.Contains(w.Body.String(), "192.0.2.1") {
				t.Fatal(w.Body.String())
			}
			_, rest, found := strings.Cut(w.Body.String(), `name="intent" value="`)
			if !found {
				t.Fatal("missing intent")
			}
			intent, _, _ := strings.Cut(rest, `"`)
			get := httptest.NewRecorder()
			h.ServeHTTP(get, httptest.NewRequest("GET", fmt.Sprintf("/ui/devices/%d", dev), nil))
			if !strings.Contains(get.Body.String(), path) {
				t.Fatal("first click deleted backup")
			}
			form := url.Values{"csrf": {"csrf-test"}, "intent": {intent}, "confirm_text": {fmt.Sprintf("delete %d", id)}}
			if w = postAction(h, path, form); w.Code != 303 {
				t.Fatalf("delete %d %s", w.Code, w.Body.String())
			}
			if kind == "snapshots" {
				_, err = st.GetSnapshotMeta(ctx, id)
			} else {
				_, _, _, err = st.GetBinaryBackup(ctx, id)
			}
			if err == nil {
				t.Fatal("backup survived confirmed deletion")
			}
			if w = postAction(h, path, form); w.Code != 404 {
				t.Fatalf("replay %d", w.Code)
			}
		})
	}
}
