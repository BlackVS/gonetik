//go:build browser

package webui

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
	"github.com/chromedp/chromedp"
	"github.com/chromedp/chromedp/kb"
)

func TestBrowserJobRunNow(t *testing.T) {
	for _, width := range []int64{1280, 390} {
		t.Run(fmt.Sprint(width), func(t *testing.T) {
			var st *sqlite.Store
			var defID int64
			ctx, base := browserOpen(t, width, 900, "/ui/jobs", func(s *sqlite.Store) {
				st = s
				device, err := s.CreateDevice(context.Background(), domain.Device{Name: "fixture-router", Address: "127.0.0.1"})
				if err != nil {
					t.Fatal(err)
				}
				defID, err = s.CreateJobDef(context.Background(), domain.JobDefinition{Name: "weekly fixture", Kind: domain.JobConfigBackup, CronExpr: "0 2 * * 0", Targets: domain.TargetSelector{Devices: []int64{device}}, Params: map[string]string{"sensitive": "true"}, Enabled: false})
				if err != nil {
					t.Fatal(err)
				}
			})
			button := fmt.Sprintf(`form[action="/ui/jobs/%d/run"] button`, defID)
			if err := chromedp.Run(ctx, chromedp.Focus(button, chromedp.ByQuery)); err != nil {
				t.Fatal(err)
			}
			if _, err := chromedp.RunResponse(ctx, chromedp.KeyEvent(kb.Enter)); err != nil {
				t.Fatal(err)
			}
			if err := chromedp.Run(ctx, chromedp.WaitVisible(`#w-jobs-runs tr[id^="run-"]`, chromedp.ByQuery)); err != nil {
				t.Fatal(err)
			}
			var text string
			if err := chromedp.Run(ctx, chromedp.Text(`#flash`, &text, chromedp.ByQuery)); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(text, "1 new runs queued") {
				t.Fatalf("feedback: %s", text)
			}
			runs, err := st.ListRuns(context.Background(), 10)
			if err != nil || len(runs) != 1 {
				t.Fatalf("runs=%+v err=%v", runs, err)
			}
			if err = st.FinishRun(context.Background(), runs[0].ID, domain.JobFailed, "", "fixture failure"); err != nil {
				t.Fatal(err)
			}
			if err = chromedp.Run(ctx, chromedp.Navigate(base+"/ui/jobs"), chromedp.Text(fmt.Sprintf("#run-%d", runs[0].ID), &text, chromedp.ByQuery)); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(text, "failed") {
				t.Fatalf("history: %s", text)
			}
			def, err := st.JobDefByID(context.Background(), defID)
			if err != nil || def.Enabled || def.CronExpr != "0 2 * * 0" {
				t.Fatalf("schedule changed: %+v %v", def, err)
			}
			// The page still has a button after another operator deletes the definition.
			if err = st.DeleteJobDef(context.Background(), defID); err != nil {
				t.Fatal(err)
			}
			if err = chromedp.Run(ctx, chromedp.Focus(button, chromedp.ByQuery), chromedp.KeyEvent(kb.Enter), chromedp.WaitVisible(`#flash .banner-error`, chromedp.ByQuery)); err != nil {
				t.Fatal(err)
			}
			if err = chromedp.Run(ctx, chromedp.Text(`#flash`, &text, chromedp.ByQuery)); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(text, "job not found") {
				t.Fatalf("missing stale error: %s", text)
			}
		})
	}
}
