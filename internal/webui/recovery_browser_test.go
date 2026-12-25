//go:build browser

package webui

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/chromedp/cdproto/browser"
	"github.com/chromedp/chromedp"
	"github.com/chromedp/chromedp/kb"
)

func TestBrowserRecoveryWorkflow(t *testing.T) {
	for _, width := range []int64{1280, 390} {
		t.Run(fmt.Sprint(width), func(t *testing.T) {
			f := recoveryFixtureUI(t)
			for i := 0; i < 30; i++ {
				_, err := f.st.CreateDevice(context.Background(), domain.Device{Name: fmt.Sprintf("target-%02d", i), Address: fmt.Sprintf("192.0.2.%d", i+1)})
				recoveryCheck(t, err)
			}
			srv := httptest.NewServer(f.handler(fakeSessions{}))
			defer srv.Close()
			options := append(chromedp.DefaultExecAllocatorOptions[:], chromedp.NoSandbox, chromedp.WindowSize(int(width), 1000))
			allocator, stop := chromedp.NewExecAllocator(context.Background(), options...)
			defer stop()
			ctx, cancel := chromedp.NewContext(allocator)
			defer cancel()
			ctx, deadline := context.WithTimeout(ctx, 70*time.Second)
			defer deadline()
			base := srv.URL + "/ui/recovery/" + f.id
			recoveryCheck(t, chromedp.Run(ctx, chromedp.EmulateViewport(width, 1000), chromedp.Navigate(base+"/artifacts/"+f.catalog.Artifacts[0].ID+"?list_page=2"), chromedp.WaitVisible("#recovery-preview", chromedp.ByQuery), chromedp.Poll(`document.querySelector('#recovery-preview').textContent.includes('<script>') && !document.querySelector('#recovery-preview script') && document.documentElement.scrollWidth<=innerWidth`, nil)))
			recoveryScreenshot(t, ctx, "recovery-preview", width)
			downloaded := downloadRecoveryArchive(t, ctx)
			reader := tar.NewReader(bytes.NewReader(downloaded))
			header, err := reader.Next()
			recoveryCheck(t, err)
			payload, err := io.ReadAll(reader)
			recoveryCheck(t, err)
			hash := sha256.Sum256(payload)
			if header.Name != "payload.rsc" || hex.EncodeToString(hash[:]) != f.catalog.Artifacts[0].SHA256 {
				t.Fatal("browser download payload mismatch")
			}
			recoveryCheck(t, chromedp.Run(ctx, chromedp.Poll(`!!document.querySelector('#recovery-preview')`, nil)))
			recoveryCheck(t, chromedp.Run(ctx, chromedp.Navigate(base+"?tab=devices&list_page=2"), chromedp.WaitVisible("#recovery-devices", chromedp.ByQuery)))
			_, err = chromedp.RunResponse(ctx, chromedp.Focus("#recovery-devices a.btn", chromedp.ByQuery), chromedp.KeyEvent(kb.Enter))
			recoveryCheck(t, err)
			recoveryCheck(t, chromedp.Run(ctx, chromedp.WaitVisible("#recovery-targets", chromedp.ByQuery), chromedp.SendKeys(`input[name=q]`, "target", chromedp.ByQuery)))
			_, err = chromedp.RunResponse(ctx, chromedp.Focus(`form[method=get] button`, chromedp.ByQuery), chromedp.KeyEvent(kb.Enter))
			recoveryCheck(t, err)
			_, err = chromedp.RunResponse(ctx, chromedp.Focus(`.pager a[href*='page=2']`, chromedp.ByQuery), chromedp.KeyEvent(kb.Enter))
			recoveryCheck(t, err)
			recoveryCheck(t, chromedp.Run(ctx, chromedp.WaitVisible("#recovery-targets", chromedp.ByQuery), chromedp.Poll(`location.search.includes('page=2') && document.querySelectorAll('#recovery-targets tbody tr').length===5 && document.documentElement.scrollWidth<=innerWidth`, nil)))
			recoveryScreenshot(t, ctx, "recovery-association", width)
			confirmRecoveryBrowser(t, ctx, chromedp.Click(`#recovery-targets tbody tr input[name=acknowledge]`, chromedp.ByQuery), chromedp.Focus(`#recovery-targets tbody tr button`, chromedp.ByQuery), chromedp.KeyEvent(kb.Enter))
			recoveryCheck(t, chromedp.Run(ctx, chromedp.Poll(`location.search.includes('page=2') && location.search.includes('q=target') && document.body.textContent.includes('Live device #26')`, nil), chromedp.Navigate(base+"?tab=devices&list_page=2"), chromedp.WaitVisible(`form[action$='/unprotect'] button`, chromedp.ByQuery)))
			confirmRecoveryBrowser(t, ctx, chromedp.Focus(`form[action$='/unprotect'] button`, chromedp.ByQuery), chromedp.KeyEvent(kb.Enter))
			recoveryCheck(t, chromedp.Run(ctx, chromedp.WaitVisible(`form[action$='/delete'] button`, chromedp.ByQuery), chromedp.Poll(`location.search.includes('tab=devices')`, nil), chromedp.Focus(`form[action$='/delete'] button`, chromedp.ByQuery), chromedp.KeyEvent(kb.Enter), chromedp.WaitVisible(`dialog[open] input[name=confirm_text]`, chromedp.ByQuery), chromedp.SendKeys(`dialog[open] input[name=confirm_text]`, "delete "+f.id, chromedp.ByQuery)))
			_, err = chromedp.RunResponse(ctx, chromedp.Click(`dialog[open] button[type=submit]`, chromedp.ByQuery))
			recoveryCheck(t, err)
			recoveryCheck(t, chromedp.Run(ctx, chromedp.Poll(`location.pathname==='/ui/recovery' && location.search.includes('page=2') && document.body.textContent.includes('No committed recovery collections')`, nil)))
		})
	}
}

func downloadRecoveryArchive(t *testing.T, ctx context.Context) []byte {
	t.Helper()
	dir := t.TempDir()
	// This browser downloads one file. A readable path alone does not
	// establish that Chrome has finished writing the archive.
	done := make(chan browser.DownloadProgressState, 1)
	listener, stop := context.WithCancel(ctx)
	defer stop()
	chromedp.ListenTarget(listener, func(event any) {
		if ev, ok := event.(*browser.EventDownloadProgress); ok && ev.State != browser.DownloadProgressStateInProgress {
			select {
			case done <- ev.State:
			default:
			}
		}
	})
	recoveryCheck(t, chromedp.Run(ctx,
		browser.SetDownloadBehavior(browser.SetDownloadBehaviorBehaviorAllow).WithDownloadPath(dir).WithEventsEnabled(true),
		chromedp.Focus(`a[href$='/download']`, chromedp.ByQuery), chromedp.KeyEvent(kb.Enter)))
	select {
	case <-ctx.Done():
		t.Fatal("browser download did not finish")
	case state := <-done:
		if state != browser.DownloadProgressStateCompleted {
			t.Fatalf("browser download ended with state %s", state)
		}
	}
	data, err := os.ReadFile(filepath.Join(dir, "gonetik-recovery.tar"))
	recoveryCheck(t, err)
	return data
}

func confirmRecoveryBrowser(t *testing.T, ctx context.Context, actions ...chromedp.Action) {
	t.Helper()
	actions = append(actions, chromedp.WaitVisible(`dialog[open] button[type=submit]`, chromedp.ByQuery), chromedp.Poll(`!document.querySelector('.htmx-settling')`, nil))
	recoveryCheck(t, chromedp.Run(ctx, actions...))
	_, err := chromedp.RunResponse(ctx, chromedp.Click(`dialog[open] button[type=submit]`, chromedp.ByQuery))
	recoveryCheck(t, err)
}

func recoveryScreenshot(t *testing.T, ctx context.Context, name string, width int64) {
	t.Helper()
	if dir := os.Getenv("GONETIK_SCREENSHOT_DIR"); dir != "" {
		var png []byte
		recoveryCheck(t, chromedp.Run(ctx, chromedp.FullScreenshot(&png, 90)))
		recoveryCheck(t, os.WriteFile(filepath.Join(dir, fmt.Sprintf("%s-%d.png", name, width)), png, 0600))
	}
}

func TestBrowserRecoveryUnauthorized(t *testing.T) {
	f := recoveryFixtureUI(t)
	srv := httptest.NewServer(f.handler(readSessions{}))
	defer srv.Close()
	allocator, stop := chromedp.NewExecAllocator(context.Background(), append(chromedp.DefaultExecAllocatorOptions[:], chromedp.NoSandbox)...)
	defer stop()
	ctx, cancel := chromedp.NewContext(allocator)
	defer cancel()
	ctx, deadline := context.WithTimeout(ctx, 30*time.Second)
	defer deadline()
	recoveryCheck(t, chromedp.Run(ctx, chromedp.Navigate(srv.URL+"/ui/recovery/"+f.id), chromedp.Poll(`document.body.textContent.includes('lacks the admin scope') && !document.body.textContent.includes('Recovered <router>')`, nil)))
}
