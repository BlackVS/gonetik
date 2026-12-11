//go:build browser

package webui

import (
	"context"
	"testing"

	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
	"github.com/chromedp/chromedp"
)

func TestBrowserBinaryBackupRefresh(t *testing.T) {
	var st *sqlite.Store
	var device int64
	ctx, _ := browserOpen(t, 1280, 900, "/ui/devices/1", func(s *sqlite.Store) {
		st = s
		var err error
		device, err = st.CreateDevice(context.Background(), domain.Device{Name: "fixture", Address: "192.0.2.1"})
		if err != nil {
			t.Fatal(err)
		}
	})
	insert := func(size int64) {
		t.Helper()
		if _, err := st.InsertBinaryBackup(context.Background(), domain.BinaryBackup{DeviceID: device, OSVersion: "7", SizeBytes: size, Reason: "manual"}, "fixture", nil); err != nil {
			t.Fatal(err)
		}
	}
	insert(12345)
	if err := chromedp.Run(ctx,
		chromedp.Click(`#tabbtn-bin`, chromedp.ByQuery),
		chromedp.Poll(`document.getElementById('tab-bin').textContent.includes('12345 B')`, nil),
	); err != nil {
		t.Fatal(err)
	}
	insert(23456)
	if err := chromedp.Run(ctx,
		chromedp.Evaluate(`htmx.trigger(document.getElementById('tab-bin'),'sse:run.finished')`, nil),
		chromedp.Poll(`document.getElementById('tab-bin').textContent.includes('23456 B')`, nil),
		chromedp.Poll(`/\d{2}:\d{2}:\d{2} UTC/.test(document.getElementById('tab-bin').textContent)`, nil),
	); err != nil {
		t.Fatal(err)
	}
}
