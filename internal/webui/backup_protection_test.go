package webui

import (
	"context"
	"fmt"
	"net/url"
	"strings"
	"testing"

	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/retention"
)

func TestBackupProtectionConfirmation(t *testing.T) {
	for _, kind := range []retention.Kind{retention.Text, retention.Binary} {
		t.Run(string(kind), func(t *testing.T) {
			h, st := testUI(t)
			ctx := context.Background()
			dev, err := st.CreateDevice(ctx, domain.Device{Name: "fixture", Address: "192.0.2.1"})
			if err != nil {
				t.Fatal(err)
			}
			var id int64
			segment := "snapshots"
			if kind == retention.Text {
				id, err = st.InsertSnapshot(ctx, domain.ConfigSnapshot{DeviceID: dev}, []byte{1}, []byte{2})
			} else {
				segment = "binary-backups"
				id, err = st.InsertBinaryBackup(ctx, domain.BinaryBackup{DeviceID: dev, BlobID: "fixture"}, "", nil)
			}
			if err != nil {
				t.Fatal(err)
			}
			path := fmt.Sprintf("/ui/devices/%d/%s/%d/protection", dev, segment, id)
			for _, protected := range []bool{true, false} {
				w := postAction(h, path, url.Values{"csrf": {"csrf-test"}})
				_, rest, found := strings.Cut(w.Body.String(), `name="intent" value="`)
				if !found {
					t.Fatal(w.Body.String())
				}
				intent, _, _ := strings.Cut(rest, `"`)
				before, err := st.BackupForDeletion(ctx, dev, id, kind)
				if err != nil || before.Protected == protected {
					t.Fatalf("first click mutated: %+v %v", before, err)
				}
				form := url.Values{"csrf": {"csrf-test"}, "intent": {intent}, "protected": {fmt.Sprint(!protected)}}
				if w = postAction(h, path, form); w.Code != 303 {
					t.Fatalf("confirm %d %s", w.Code, w.Body.String())
				}
				after, err := st.BackupForDeletion(ctx, dev, id, kind)
				if err != nil || after.Protected != protected {
					t.Fatalf("wrong protection: %+v %v", after, err)
				}
				if protected {
					deletion := strings.TrimSuffix(path, "protection") + "delete"
					if w = postAction(h, deletion, url.Values{"csrf": {"csrf-test"}}); w.Code != 409 {
						t.Fatalf("protected deletion: %d", w.Code)
					}
				}
				if w = postAction(h, path, form); w.Code == 303 {
					t.Fatal("replayed protection intent")
				}
			}
		})
	}
}
