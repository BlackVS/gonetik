//go:build browser

package webui

import (
	"context"
	"fmt"
	"log/slog"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/chromedp/chromedp"
	"github.com/chromedp/chromedp/kb"
	"github.com/go-chi/chi/v5"

	"github.com/BlackVS/gonetik/internal/instancebackup"
)

// TestBrowserInstanceBackupCard checks what no handler test can: that the card
// stays inside a phone-wide page while it holds long unbroken failure text,
// object keys and operation IDs, that recorded text is shown as text, and that
// the refresh link rereads the state file instead of only moving a fragment.
func TestBrowserInstanceBackupCard(t *testing.T) {
	for _, width := range []int64{1280, 390} {
		t.Run(fmt.Sprint(width), func(t *testing.T) {
			dir := backupDir(t)
			now := time.Now()
			reason := `upload refused <script>window.injected=true</script> ` + strings.Repeat("long-failure-token", 40)
			pending := &instancebackup.Attempt{ID: "op-pending", Operation: "op-pending", Phase: instancebackup.PhaseUploading, StartedAt: now.Add(-time.Hour),
				Failure: &instancebackup.Failure{Phase: instancebackup.PhaseUploading, Message: reason, Action: "the captured operation is retained; the next backup run retries it before taking a new capture"}}
			old := backupSuccess(now.Add(-9 * 24 * time.Hour))
			old.Remote.Key = "gonetik/instances/" + strings.Repeat("0123456789abcdef", 12) + ".age"
			writeBackupState(t, dir, backupState(func(s *instancebackup.State) {
				s.LastSuccess, s.Current, s.LastAttempt = old, pending, pending
				s.RetainedFailed = []string{strings.Repeat("ab", 16), strings.Repeat("cd", 16), strings.Repeat("ef", 16)}
				s.Alert = &instancebackup.Alert{Condition: instancebackup.AlertFailed, Phase: instancebackup.PhaseUploading, Since: now.Add(-time.Hour), Notified: instancebackup.AlertOK,
					Error:   "delivery failed on: " + strings.Repeat("unbroken-channel-error", 30),
					Pending: []instancebackup.PendingNotice{{Kind: instancebackup.AlertFailed, Phase: instancebackup.PhaseUploading, At: now.Add(-time.Hour), Delivered: []string{}}}}
			}))

			_, st := testUI(t)
			root := chi.NewRouter()
			root.Mount("/ui", Handler(Config{Store: st, Sessions: fakeSessions{}, Logger: slog.New(slog.DiscardHandler), InstanceBackup: InstanceBackupInfo{StateDir: dir}}))
			srv := httptest.NewServer(root)
			defer srv.Close()
			opts := append(chromedp.DefaultExecAllocatorOptions[:], chromedp.NoSandbox, chromedp.WindowSize(int(width), 900))
			alloc, cancel := chromedp.NewExecAllocator(context.Background(), opts...)
			defer cancel()
			ctx, cancel := chromedp.NewContext(alloc)
			defer cancel()
			ctx, cancel = context.WithTimeout(ctx, 45*time.Second)
			defer cancel()

			// inside reports whether the page and the card fit the viewport.
			const inside = `(()=>{const c=document.querySelector('#instance-backup').getBoundingClientRect(); return document.documentElement.scrollWidth<=innerWidth && c.left>=0 && c.right<=innerWidth && Array.from(document.querySelectorAll('#instance-backup *')).every(e=>e.getBoundingClientRect().right<=innerWidth+1)})()`
			var status, shown, pendingText, retained, alerts string
			var fits, injected, pillSeen, aboveSettings bool
			if err := chromedp.Run(ctx, chromedp.EmulateViewport(width, 900), chromedp.Navigate(srv.URL+"/ui/admin?tab=instance"),
				chromedp.WaitVisible(`#instance-backup-status`, chromedp.ByQuery),
				chromedp.Text(`#instance-backup-status`, &status, chromedp.ByQuery),
				chromedp.Text(`#instance-backup-reason`, &shown, chromedp.ByQuery),
				chromedp.Text(`#instance-backup-pending`, &pendingText, chromedp.ByQuery),
				chromedp.Text(`#instance-backup-retained`, &retained, chromedp.ByQuery),
				chromedp.Text(`#instance-backup-alerts`, &alerts, chromedp.ByQuery),
				chromedp.Evaluate(inside, &fits),
				chromedp.Evaluate(`window.injected===true`, &injected),
				chromedp.Evaluate(`(()=>{const p=document.querySelector('#instance-backup-status .pill-bad'); if(!p) return false; const r=p.getBoundingClientRect(); return r.width>0 && r.height>0 && r.top>=0 && r.bottom<=innerHeight})()`, &pillSeen),
				chromedp.Evaluate(`document.querySelector('#instance-backup').getBoundingClientRect().bottom<=document.querySelector('.instance-settings').getBoundingClientRect().top`, &aboveSettings),
			); err != nil {
				t.Fatalf("open the Instance page: %v (is Chrome installed?)", err)
			}
			recoveryScreenshot(t, ctx, "instance-backup-overdue", width)
			if !fits {
				var wide string
				_ = chromedp.Run(ctx, chromedp.Evaluate(`JSON.stringify(Array.from(document.querySelectorAll('#instance-backup *')).filter(e=>e.getBoundingClientRect().right>innerWidth).map(e=>({tag:e.tagName,id:e.id,cls:e.className,right:e.getBoundingClientRect().right})).slice(0,12))`, &wide))
				t.Fatalf("the card or the page is wider than the viewport: %s", wide)
			}
			if !strings.Contains(status, "overdue") || shown != reason || injected || !pillSeen || !aboveSettings ||
				!strings.Contains(pendingText, "pending") || !strings.Contains(pendingText, "uploading") || !strings.Contains(retained, "3 retained") || !strings.Contains(retained, strings.Repeat("ef", 16)) ||
				!strings.Contains(alerts, "1 not delivered") || !strings.Contains(alerts, "backup failed") {
				t.Fatalf("status=%q reason matches=%v injected=%v overdue pill on screen=%v above settings=%v pending=%q retained=%q alerts=%q", status, shown == reason, injected, pillSeen, aboveSettings, pendingText, retained, alerts)
			}

			// The coordinator finishes a run; the refresh link must show it.
			writeBackupState(t, dir, backupState(func(s *instancebackup.State) {
				s.LastSuccess, s.LastAttempt = backupSuccess(time.Now()), backupSuccess(time.Now())
			}))
			refresh := func() {
				t.Helper()
				// RunResponse waits for the reload; polling across it loses the page's context.
				if _, err := chromedp.RunResponse(ctx, chromedp.Focus(`#instance-backup-refresh`, chromedp.ByQuery), chromedp.KeyEvent(kb.Enter)); err != nil {
					t.Fatalf("the refresh link did not reload the page: %v", err)
				}
			}
			refresh()
			if err := chromedp.Run(ctx,
				chromedp.Poll(`(()=>{const s=document.querySelector('#instance-backup-status'), p=document.querySelector('#instance-backup-pending'); return !!s && s.textContent.includes('recent') && !s.textContent.includes('overdue') && p.textContent.trim()==='None' && !!document.querySelector('#instance-backup-attempt .pill-ok')})()`, nil),
				chromedp.Evaluate(inside, &fits),
			); err != nil {
				t.Fatalf("the refresh link did not show the new state: %v", err)
			}
			recoveryScreenshot(t, ctx, "instance-backup-recent", width)
			if !fits {
				t.Fatal("the healthy card is wider than the viewport")
			}

			// A damaged file is a message in place; the rest of the page still works.
			if err := os.WriteFile(filepath.Join(dir, "state.json"), []byte(`{"format":"gonetik-instance-backup","version":1,`), 0640); err != nil {
				t.Fatal(err)
			}
			var notice string
			var formUsable bool
			refresh()
			if err := chromedp.Run(ctx,
				chromedp.WaitVisible(`#instance-backup[data-backup-state=invalid] #instance-backup-notice`, chromedp.ByQuery),
				chromedp.Text(`#instance-backup-notice`, &notice, chromedp.ByQuery),
				chromedp.Evaluate(inside, &fits),
				chromedp.Evaluate(`!document.querySelector('#instance-backup-status') && !document.querySelector('#flash .banner-error') && !!document.querySelector('form[action="/ui/admin/instance"] [name=public_url]')`, &formUsable),
			); err != nil {
				t.Fatalf("a damaged state file did not render as a notice: %v", err)
			}
			recoveryScreenshot(t, ctx, "instance-backup-invalid", width)
			if !strings.Contains(notice, "status unknown") || !strings.Contains(notice, "not a valid state file") || !fits || !formUsable {
				t.Fatalf("notice=%q fits=%v page usable=%v", notice, fits, formUsable)
			}
		})
	}
}
