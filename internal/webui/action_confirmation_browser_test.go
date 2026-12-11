//go:build browser

package webui

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
	"github.com/chromedp/chromedp"
)

func confirmBrowserAction(t *testing.T, ctx context.Context, actions ...chromedp.Action) {
	t.Helper()
	actions = append(actions, chromedp.WaitVisible(`dialog[open] button[type=submit]`, chromedp.ByQuery), chromedp.Poll(`!document.querySelector('.htmx-settling')`, nil))
	if err := chromedp.Run(ctx, actions...); err != nil {
		t.Fatal(err)
	}
	if _, err := chromedp.RunResponse(ctx, chromedp.Click(`dialog[open] button[type=submit]`, chromedp.ByQuery)); err != nil {
		t.Fatal(err)
	}
}

func TestBrowserBackupConfirmation(t *testing.T) {
	for _, width := range []int64{1280, 390} {
		t.Run(fmt.Sprint(width), func(t *testing.T) {
			var st *sqlite.Store
			ctx, _ := browserOpen(t, width, 900, "/ui/devices/1", func(s *sqlite.Store) {
				st = s
				if _, err := s.CreateDevice(context.Background(), domain.Device{Name: "fixture", Address: "192.0.2.1"}); err != nil {
					t.Fatal(err)
				}
			})
			for _, action := range []string{"backup", "binary-backup"} {
				selector := fmt.Sprintf(`form[action="/ui/devices/1/%s"] button`, action)
				var label string
				if err := chromedp.Run(ctx, chromedp.Text(selector, &label, chromedp.ByQuery)); err != nil {
					t.Fatal(err)
				}
				if label != "Create config backup" && label != "Create binary backup" {
					t.Fatalf("ambiguous label %q", label)
				}
				before, _ := st.ListRuns(context.Background(), 10)
				if err := chromedp.Run(ctx, chromedp.Click(selector, chromedp.ByQuery), chromedp.WaitVisible(`dialog[open] button[type=submit]`, chromedp.ByQuery)); err != nil {
					t.Fatal(err)
				}
				after, _ := st.ListRuns(context.Background(), 10)
				if len(after) != len(before) {
					t.Fatal("opening confirmation created a backup")
				}
				var description string
				if err := chromedp.Run(ctx, chromedp.Text(`dialog[open]`, &description, chromedp.ByQuery)); err != nil {
					t.Fatal(err)
				}
				if !strings.Contains(description, label) || !strings.Contains(description, "fixture") || !strings.Contains(description, "192.0.2.1") || !strings.Contains(description, "Gonetik will connect") {
					t.Fatalf("incomplete confirmation: %s", description)
				}
				if dir := os.Getenv("GONETIK_SCREENSHOT_DIR"); dir != "" {
					var png []byte
					if err := chromedp.Run(ctx, chromedp.FullScreenshot(&png, 90)); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("descriptive-%s-%d.png", action, width)), png, 0600); err != nil {
						t.Fatal(err)
					}
				}
				if err := chromedp.Run(ctx, chromedp.Click(`dialog[open] button[type=button]`, chromedp.ByQuery), chromedp.Poll(`!document.querySelector('dialog[open]')`, nil), chromedp.Click(selector, chromedp.ByQuery), chromedp.WaitVisible(`dialog[open] button[type=submit]`, chromedp.ByQuery), chromedp.Poll(`document.querySelector('dialog[open]')!==null`, nil)); err != nil {
					t.Fatal(err)
				}
				if err := chromedp.Run(ctx, chromedp.Poll(`!document.querySelector('.htmx-settling') && !document.querySelector('input[name=protect_backup]').checked`, nil), chromedp.Click(`dialog[open] input[name=protect_backup]`, chromedp.ByQuery), chromedp.Click(`dialog[open] button[type=submit]`, chromedp.ByQuery)); err != nil {
					t.Fatal(err)
				}
				var message string
				if err := chromedp.Run(ctx, chromedp.WaitNotPresent(`dialog[open]`, chromedp.ByQuery), chromedp.Text(`#flash .banner-ok`, &message, chromedp.ByQuery, chromedp.NodeVisible)); err != nil {
					t.Fatal(err)
				}
				if !strings.Contains(message, "Backup enqueued") {
					t.Fatalf("unexpected result %q", message)
				}
				after, _ = st.ListRuns(context.Background(), 10)
				if len(after) != len(before)+1 {
					t.Fatal("confirmation did not create exactly one run")
				}
				if !after[0].ProtectBackup {
					t.Fatal("confirmation lost protection choice")
				}
			}
		})
	}
}
