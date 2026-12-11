//go:build browser

package webui

import (
	"context"
	"fmt"
	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
	"github.com/chromedp/chromedp"
	"github.com/chromedp/chromedp/kb"
	"strings"
	"testing"
)

func TestBrowserJobEdit(t *testing.T) {
	for _, width := range []int64{1280, 390} {
		t.Run(fmt.Sprint(width), func(t *testing.T) {
			var st *sqlite.Store
			var id, target int64
			ctx, base := browserOpen(t, width, 900, "/ui/jobs", func(s *sqlite.Store) {
				st = s
				var err error
				target, err = s.CreateDevice(context.Background(), domain.Device{Name: "intended", Address: "192.0.2.1", Tags: []string{"branch west", "branch, east"}})
				if err != nil {
					t.Fatal(err)
				}
				if _, err = s.CreateDevice(context.Background(), domain.Device{Name: "unintended", Address: "192.0.2.2", Tags: []string{"west", "east"}}); err != nil {
					t.Fatal(err)
				}
				id, err = s.CreateJobDef(context.Background(), domain.JobDefinition{Name: "weekly", Kind: domain.JobBinaryBackup, CronExpr: "0 2 * * 0", Targets: domain.TargetSelector{Tags: []string{"branch west", "branch, east"}}, Enabled: false})
				if err != nil {
					t.Fatal(err)
				}
			})
			link := fmt.Sprintf(`a[href="/ui/jobs/%d/edit"]`, id)
			var name, text string
			var overflow bool
			if err := chromedp.Run(ctx, chromedp.Focus(link, chromedp.ByQuery), chromedp.KeyEvent(kb.Enter), chromedp.WaitVisible(`input[name="name"]`, chromedp.ByQuery), chromedp.Value(`input[name="name"]`, &name, chromedp.ByQuery)); err != nil {
				t.Fatal(err)
			}
			if name != "weekly" {
				t.Fatal("form not prefilled")
			}
			// A name-only save must retain literal tag values and the resolved fleet.
			if err := chromedp.Run(ctx, chromedp.SetValue(`input[name="name"]`, "renamed", chromedp.ByQuery), chromedp.Focus(`.job-editor button[type="submit"]`, chromedp.ByQuery), chromedp.KeyEvent(kb.Enter), chromedp.WaitVisible(link, chromedp.ByQuery)); err != nil {
				t.Fatal(err)
			}
			unchanged, err := st.JobDefByID(context.Background(), id)
			if err != nil || len(unchanged.Targets.Tags) != 2 || unchanged.Targets.Tags[0] != "branch west" || unchanged.Targets.Tags[1] != "branch, east" {
				t.Fatalf("tag values changed: %+v %v", unchanged.Targets, err)
			}
			resolved, err := st.ResolveTargets(context.Background(), unchanged.Targets)
			if err != nil || len(resolved) != 1 || resolved[0] != target {
				t.Fatalf("target fleet changed: %v %v", resolved, err)
			}
			if err := chromedp.Run(ctx, chromedp.Navigate(base+fmt.Sprintf("/ui/jobs/%d/edit", id)), chromedp.WaitVisible(`.job-editor`, chromedp.ByQuery)); err != nil {
				t.Fatal(err)
			}
			if err := chromedp.Run(ctx, chromedp.SetValue(`input[name="cron"]`, "invalid", chromedp.ByQuery), chromedp.Focus(`.job-editor button[type="submit"]`, chromedp.ByQuery), chromedp.KeyEvent(kb.Enter), chromedp.WaitVisible(`#flash .banner-error`, chromedp.ByQuery), chromedp.Text(`#flash`, &text, chromedp.ByQuery)); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(text, "invalid cron") {
				t.Fatal(text)
			}
			if err := chromedp.Run(ctx, chromedp.SetValue(`input[name="name"]`, "daily", chromedp.ByQuery), chromedp.SetValue(`input[name="cron"]`, "10 0 * * *", chromedp.ByQuery), chromedp.Focus(`.job-editor button[type="submit"]`, chromedp.ByQuery), chromedp.KeyEvent(kb.Enter), chromedp.WaitVisible(link, chromedp.ByQuery)); err != nil {
				t.Fatal(err)
			}
			def, err := st.JobDefByID(context.Background(), id)
			if err != nil || def.Name != "daily" || def.CronExpr != "10 0 * * *" || def.Enabled {
				t.Fatalf("save: %+v %v", def, err)
			}
			if err := chromedp.Run(ctx, chromedp.Navigate(base+fmt.Sprintf("/ui/jobs/%d/edit", id)), chromedp.WaitVisible(`.job-editor`, chromedp.ByQuery), chromedp.Evaluate(`document.documentElement.scrollWidth>innerWidth`, &overflow)); err != nil {
				t.Fatal(err)
			}
			if overflow {
				t.Fatal("editor overflows")
			}
			if err = st.SetJobDefEnabled(context.Background(), id, true); err != nil {
				t.Fatal(err)
			}
			if err := chromedp.Run(ctx, chromedp.Focus(`.job-editor button[type="submit"]`, chromedp.ByQuery), chromedp.KeyEvent(kb.Enter), chromedp.WaitVisible(`#flash .banner-error`, chromedp.ByQuery), chromedp.Text(`#flash`, &text, chromedp.ByQuery)); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(text, "job changed") {
				t.Fatal("stale edit not visible: " + text)
			}
		})
	}
}
