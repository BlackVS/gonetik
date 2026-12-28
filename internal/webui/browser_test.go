//go:build browser

// Browser tests. These need a Chrome/Chromium binary, so they are behind a tag
// and do not run in the default `go test ./...`:
//
//	go test -tags browser ./internal/webui/
//
// They exist because the rest of the suite structurally cannot see these bugs.
// A Go test asserts the headers and HTML the server sends; it cannot assert what
// htmx and the DOM then *do* with them — and that gap is where every one of the
// failures below actually shipped, while the suite was green:
//
//   - htmx discards 4xx bodies by default, so every error message in the app
//     rendered nothing at all and the button just looked dead;
//   - the banner then rendered off-screen, which to a user is the same thing;
//   - an account action swapped the whole page into the posting form, so the
//     page appeared a second time nested inside its own panel.
//
// Each test below asserts the *user-visible* outcome (is it on screen?), not the
// mechanism, so it stays true if the mechanism is reimplemented.
package webui

import (
	"context"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/chromedp/chromedp"
	"github.com/chromedp/chromedp/kb"

	"github.com/BlackVS/gonetik/internal/store/sqlite"
)

// browserPage boots the account page in a real browser and returns a context to
// drive it. width < 900 collapses the two-column layout and turns the sidebar
// into a sticky top bar — the mode in which the banner bugs were reachable.
//
// Chrome runs beside the test, not as a separate service container. That is not
// a preference: the passkey tests (internal/api) need the app on `localhost` for
// WebAuthn, which only works when the browser is on this machine, and one
// mechanism for both is better than two.
func browserPage(t *testing.T, width, height int64) (context.Context, string) {
	t.Helper()
	return browserOpen(t, width, height, "/ui/account", nil)
}

func TestBrowserAddDeviceBackdrop(t *testing.T) {
	for _, width := range []int64{1280, 390} {
		t.Run(fmt.Sprint(width), func(t *testing.T) {
			ctx, base := browserOpen(t, width, 844, "/ui/devices", nil)
			open := chromedp.Click(`[data-open-dialog="add-device"]`, chromedp.ByQuery)
			var preserved bool
			if err := chromedp.Run(ctx,
				open,
				chromedp.SendKeys(`#add-device input[name=name]`, "edge-lab", chromedp.ByQuery),
				chromedp.MouseClickXY(1, 1),
				chromedp.Evaluate(`document.querySelector('#add-device:modal input[name=name]')?.value === 'edge-lab'`, &preserved),
			); err != nil {
				t.Fatal(err)
			}
			if !preserved {
				t.Fatal("backdrop click dismissed Add device or lost the name")
			}
			if err := chromedp.Run(ctx,
				chromedp.Click(`#add-device button[type=button]`, chromedp.ByQuery),
				chromedp.WaitNotPresent(`#add-device[open]`, chromedp.ByQuery),
				open,
				chromedp.KeyEvent(kb.Escape),
				chromedp.WaitNotPresent(`#add-device[open]`, chromedp.ByQuery),
				chromedp.Navigate(base+"/ui/jobs"),
				chromedp.Click(`[data-open-dialog="new-job"]`, chromedp.ByQuery),
				chromedp.WaitVisible(`#new-job[open]`, chromedp.ByQuery),
				chromedp.MouseClickXY(1, 1),
				chromedp.WaitNotPresent(`#new-job[open]`, chromedp.ByQuery),
			); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestBrowserBackupSetup(t *testing.T) {
	for _, width := range []int64{1280, 390} {
		t.Run(fmt.Sprint(width), func(t *testing.T) {
			ctx, _ := browserOpen(t, width, 844, "/ui/devices", nil)
			var script, status string
			username := "gonetik-backup"
			if width == 390 {
				username = "backup-user"
			}
			if err := chromedp.Run(ctx,
				chromedp.Click(`[data-open-dialog="add-device"]`, chromedp.ByQuery),
				chromedp.ActionFunc(func(ctx context.Context) error {
					var value string
					if err := chromedp.Value(`#add-device input[name="username"]`, &value, chromedp.ByQuery).Do(ctx); err != nil {
						return err
					}
					if value != "gonetik-backup" {
						return fmt.Errorf("initial SSH username = %q", value)
					}
					if username != value {
						return chromedp.SetValue(`#add-device input[name="username"]`, username, chromedp.ByQuery).Do(ctx)
					}
					return nil
				}),
				chromedp.SendKeys(`#add-device input[name="name"]`, "bootstrap-router", chromedp.ByQuery),
				chromedp.SendKeys(`#add-device input[name="address"]`, "192.0.2.1", chromedp.ByQuery),
				chromedp.Click(`#add-device input[name="generate_key"]`, chromedp.ByQuery),
				chromedp.Click(`#add-device button[type="submit"]`, chromedp.ByQuery),
				chromedp.WaitVisible(`input[name="from"]`, chromedp.ByQuery),
				chromedp.Evaluate(`Object.defineProperty(navigator, 'clipboard', {configurable:true,value:{writeText:async text=>{window.copiedImport=text}}})`, nil),
				chromedp.Focus(`[data-copy-script="setup-import-command"]`, chromedp.ByQuery),
				chromedp.KeyEvent(kb.Enter),
				chromedp.Poll(`window.copiedImport===document.getElementById('setup-import-command').textContent && document.getElementById('setup-import-copy-status').textContent==='Command copied.'`, nil),
				chromedp.Evaluate(`Object.defineProperty(navigator, 'clipboard', {configurable:true,value:{writeText:async()=>{throw new Error('denied')}}})`, nil),
				chromedp.KeyEvent(kb.Enter),
				chromedp.Poll(`document.getElementById('setup-import-copy-status').textContent.includes('copy it manually') && window.getSelection().toString()===document.getElementById('setup-import-command').textContent`, nil),
				chromedp.Poll(`(()=>{const c=document.getElementById('setup-import-command').getBoundingClientRect(), b=document.querySelector('[data-copy-script="setup-import-command"]').getBoundingClientRect(); return b.left>=c.right && b.right<=innerWidth})()`, nil),
				chromedp.SendKeys(`input[name="from"]`, "192.0.2.10/32", chromedp.ByQuery),
				chromedp.Click(`form[action$="/setup"] button`, chromedp.ByQuery),
				chromedp.WaitVisible(`#setup-script`, chromedp.ByQuery),
				chromedp.Value(`#setup-script`, &script, chromedp.ByQuery),
				// Delay rejection so reading the status immediately after click reliably
				// exposes the race between the test and the async clipboard handler.
				chromedp.Evaluate(`Object.defineProperty(navigator, 'clipboard', {configurable:true,value:{writeText:()=>new Promise((resolve,reject)=>setTimeout(()=>reject(new Error('denied')),150))}})`, nil),
				// The post-render scroll can move a pointer target between locating and
				// clicking it. Keyboard activation exercises the same button reliably.
				chromedp.Focus(`[data-copy-script="setup-script"]`, chromedp.ByQuery),
				chromedp.KeyEvent(kb.Enter),
				chromedp.Poll(`document.getElementById('setup-copy-status').textContent.includes('copy it manually')`, nil),
				chromedp.Text(`#setup-copy-status`, &status, chromedp.ByQuery),
			); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(script, `name="`+username+`"`) {
				t.Fatalf("provisioning script does not use the chosen SSH username %q", username)
			}
			if !strings.Contains(script, "policy=ssh,read,write,sensitive,policy,test,ftp") || !strings.Contains(script, "address=192.0.2.10/32") || !strings.Contains(status, "copy it manually") {
				t.Fatalf("script/fallback unavailable: %s", status)
			}
			var selection, overflow bool
			if err := chromedp.Run(ctx, chromedp.Evaluate(`(()=>{const t=document.getElementById('setup-script');return t.selectionEnd-t.selectionStart===t.value.length})()`, &selection), chromedp.Evaluate(`document.documentElement.scrollWidth>window.innerWidth`, &overflow)); err != nil {
				t.Fatal(err)
			}
			if !selection || overflow {
				var wide string
				_ = chromedp.Run(ctx, chromedp.Evaluate(`JSON.stringify(Array.from(document.querySelectorAll('body *')).filter(e=>e.getBoundingClientRect().right>innerWidth).map(e=>({tag:e.tagName,cls:e.className,id:e.id,w:e.getBoundingClientRect().width})).slice(0,12))`, &wide))
				t.Log(wide)
				t.Fatalf("selection=%v overflow=%v", selection, overflow)
			}
		})
	}
}

// browserOpen is browserPage for any path, with a hook to seed the store
// before the first navigation.
func browserOpen(t *testing.T, width, height int64, path string, seed func(*sqlite.Store)) (context.Context, string) {
	t.Helper()
	h, st := userUI(t, time.Now())
	if seed != nil {
		seed(st)
	}
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)

	opts := append(chromedp.DefaultExecAllocatorOptions[:],
		chromedp.NoSandbox, // required as root in a container
		chromedp.WindowSize(int(width), int(height)),
	)
	allocCtx, cancelAlloc := chromedp.NewExecAllocator(context.Background(), opts...)
	t.Cleanup(cancelAlloc)

	ctx, cancel := chromedp.NewContext(allocCtx)
	t.Cleanup(cancel)
	ctx, cancelTimeout := context.WithTimeout(ctx, 45*time.Second)
	t.Cleanup(cancelTimeout)
	base := srv.URL

	// Wait on the heading, not on #page: the swap slot is `display: contents`,
	// so it generates no layout box and is never "visible" to the browser.
	if err := chromedp.Run(ctx,
		chromedp.EmulateViewport(width, height),
		chromedp.Navigate(base+path),
		chromedp.WaitVisible(`h1`, chromedp.ByQuery),
	); err != nil {
		t.Fatalf("open %s at %s: %v (is Chrome installed?)", path, base, err)
	}
	return ctx, base
}

func TestBrowserAccountPasswordConfirmation(t *testing.T) {
	for _, width := range []int64{390, 1280} {
		t.Run(fmt.Sprint(width), func(t *testing.T) {
			ctx, _ := browserPage(t, width, 844)
			const confirm = `.account-password input[name="confirm"][type="password"][autocomplete="new-password"][required]`
			const submit = `.account-password button`
			var invalid, overflow bool
			if err := chromedp.Run(ctx,
				chromedp.SendKeys(`.account-password input[name="current"]`, "wrong-password", chromedp.ByQuery),
				chromedp.SendKeys(`.account-password input[name="new"]`, "new-password", chromedp.ByQuery),
				chromedp.Click(submit, chromedp.ByQuery),
				chromedp.Evaluate(`document.activeElement.matches('.account-password input[name="confirm"]:invalid')`, &invalid),
				chromedp.SendKeys(confirm, "new-passwOrd", chromedp.ByQuery),
				chromedp.Click(submit, chromedp.ByQuery),
				chromedp.Poll(`document.querySelector('#flash')?.textContent.includes("New passwords do not match")`, nil),
				chromedp.Evaluate(`document.documentElement.scrollWidth > window.innerWidth`, &overflow),
				chromedp.SetValue(confirm, "new-password", chromedp.ByQuery),
				chromedp.Click(submit, chromedp.ByQuery),
				chromedp.Poll(`document.querySelector('#flash')?.textContent.includes("current password is wrong") && !document.querySelector('#flash').textContent.includes("do not match")`, nil),
			); err != nil {
				t.Fatal(err)
			}
			if !invalid || overflow {
				t.Fatalf("empty confirmation focused = %v, horizontal overflow = %v", invalid, overflow)
			}
		})
	}
}

// TestBrowserErrorBannerRenders: htmx does not swap 4xx bodies by default, so
// without the beforeSwap handler in app.js the server's error reaches the
// browser and is thrown away — the button disables, re-enables, and nothing
// else happens. No Go test can see this: the response is identical either way.
func TestBrowserErrorBannerRenders(t *testing.T) {
	ctx, _ := browserPage(t, 1280, 900)

	var banner string
	if err := chromedp.Run(ctx,
		chromedp.SendKeys(`input[name="current"]`, "wrong-password", chromedp.ByQuery),
		chromedp.SendKeys(`input[name="new"]`, "a-long-enough-password", chromedp.ByQuery),
		chromedp.SendKeys(`.account-password input[name="confirm"]`, "a-long-enough-password", chromedp.ByQuery),
		chromedp.Click(`form[action="/ui/account/password"] button`, chromedp.ByQuery),
		chromedp.Text(`#flash .banner-error`, &banner, chromedp.ByQuery, chromedp.NodeVisible),
	); err != nil {
		t.Fatalf("no error banner ever appeared: %v\n"+
			"htmx discards 4xx bodies unless app.js opts them back in — without that, "+
			"every error in the app is invisible and the button looks dead", err)
	}
	if banner == "" {
		t.Fatal("the error banner is empty")
	}
	t.Logf("banner: %q", banner)
}

// TestBrowserErrorBannerIsOnScreen: #flash sits at the top of <main>, so an error
// raised by a form further down swaps in off-screen. Rendering it is not enough
// — to the person who pressed the button, an error they cannot see and a button
// that did nothing are the same event.
//
// The viewport is narrow on purpose: the sidebar is `position: sticky` and
// becomes a top bar below 900px, which is what made an earlier fix (scrolling
// #flash to the top of the viewport) park the banner *underneath* that bar.
func TestBrowserErrorBannerIsOnScreen(t *testing.T) {
	ctx, _ := browserPage(t, 800, 600)

	var scrolledTo float64
	var visible bool
	if err := chromedp.Run(ctx,
		// Fill and submit from JS so the click does not scroll the button into
		// view — the whole point is to submit while scrolled away from #flash.
		chromedp.Evaluate(`
			document.querySelector('input[name="current"]').value = "wrong-password";
			document.querySelector('input[name="new"]').value = "a-long-enough-password";
			document.querySelector('.account-password input[name="confirm"]').value = "a-long-enough-password";
			window.scrollTo(0, document.body.scrollHeight);
			window.scrollY;
		`, &scrolledTo),
	); err != nil {
		t.Fatal(err)
	}
	if scrolledTo == 0 {
		t.Skip("page is not tall enough to scroll at this viewport; nothing to assert")
	}

	if err := chromedp.Run(ctx,
		chromedp.Evaluate(`document.querySelector('form[action="/ui/account/password"] button').click(); true`, nil),
		chromedp.WaitVisible(`#flash .banner-error`, chromedp.ByQuery),
	); err != nil {
		t.Fatal(err)
	}

	// The banner is scrolled into view with `behavior: "smooth"`, so poll rather
	// than sampling once mid-animation. This does not weaken the check: if the
	// scroll never happens, the page stays where it was and every sample fails.
	//
	// The question is not "is the node in the DOM" — the previous test settles
	// that — but "can the user see it", so measure against the sticky top bar,
	// not the viewport edge. Aligning the banner with the top of the viewport is
	// exactly how an earlier fix hid it *behind* that bar.
	const onScreen = `(() => {
		const b = document.querySelector('#flash .banner-error');
		if (!b) return false;
		const r = b.getBoundingClientRect();
		const bar = document.querySelector('.sidebar');
		const top = bar ? Math.max(0, bar.getBoundingClientRect().bottom) : 0;
		return r.height > 0 && r.top >= top - 1 && r.bottom <= window.innerHeight;
	})()`
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if err := chromedp.Run(ctx, chromedp.Evaluate(onScreen, &visible)); err != nil {
			t.Fatal(err)
		}
		if visible {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}

	var scrollY float64
	_ = chromedp.Run(ctx, chromedp.Evaluate(`window.scrollY`, &scrollY))
	t.Fatalf("the error banner never came on screen (scrollY settled at %.0f, was %.0f): "+
		"it rendered off-screen or behind the sticky top bar, so the user sees nothing "+
		"happen — the same symptom as the button doing nothing at all", scrollY, scrolledTo)
}

func TestBrowserAccountRapidReopen(t *testing.T) {
	for _, width := range []int64{390, 1280} {
		t.Run(fmt.Sprint(width), func(t *testing.T) {
			ctx, _ := browserOpen(t, width, 844, "/ui/account", func(st *sqlite.Store) {
				if err := st.SetUserTOTP(t.Context(), 1, []byte("fixture")); err != nil {
					t.Fatal(err)
				}
				if err := st.ConfirmUserTOTP(t.Context(), 1); err != nil {
					t.Fatal(err)
				}
			})
			// Reopen in the same task so the browser must deliver the old
			// close event after the new input, regardless of frame timing.
			var blank, retained, cleared bool
			if err := chromedp.Run(ctx,
				chromedp.Click(`[data-open-dialog="disable-totp"]`, chromedp.ByQuery),
				chromedp.Evaluate(`(() => {
					const d = document.querySelector('#disable-totp');
					const input = d.querySelector('input[type=password]');
					window.closeCount = 0;
					d.addEventListener('close', () => window.closeCount++);
					input.value = 'first';
					d.close();
					const trigger = document.querySelector('[data-open-dialog="disable-totp"]');
					trigger.focus();
					trigger.click();
					const empty = d.open && input.value === '';
					input.value = 'second';
					return empty;
				})()`, &blank),
				chromedp.Poll(`window.closeCount === 1`, nil),
				chromedp.Evaluate(`document.querySelector('#disable-totp:modal input[type=password]')?.value === 'second'`, &retained),
				chromedp.KeyEvent(kb.Escape),
				chromedp.Poll(`window.closeCount === 2`, nil),
				chromedp.Evaluate(`document.querySelector('#disable-totp input[type=password]').value === '' &&
					document.activeElement.matches('[data-open-dialog="disable-totp"]')`, &cleared),
			); err != nil {
				t.Fatal(err)
			}
			if !blank || !retained || !cleared {
				t.Fatalf("blank on reopen = %t, retained after stale close = %t, cleared with focus restored = %t", blank, retained, cleared)
			}
		})
	}
}

func TestBrowserAccountDismissPreviousError(t *testing.T) {
	ctx, _ := browserOpen(t, 390, 844, "/ui/account", func(st *sqlite.Store) {
		if err := st.SetUserTOTP(t.Context(), 1, []byte("fixture")); err != nil {
			t.Fatal(err)
		}
		if err := st.ConfirmUserTOTP(t.Context(), 1); err != nil {
			t.Fatal(err)
		}
	})
	failDisable := chromedp.Tasks{
		chromedp.Click(`[data-open-dialog="disable-totp"]`, chromedp.ByQuery),
		chromedp.SendKeys(`#disable-totp input[name=password]`, "wrong-password", chromedp.ByQuery),
		chromedp.Click(`#disable-totp button[type=submit]`, chromedp.ByQuery),
		chromedp.WaitVisible(`#flash .banner-error`, chromedp.ByQuery),
	}
	var stale, overflow bool
	if err := chromedp.Run(ctx,
		failDisable,
		chromedp.SendKeys(`#flash button[aria-label="Dismiss error"]`, kb.Enter, chromedp.ByQuery),
		chromedp.WaitNotPresent(`#flash .banner-error`, chromedp.ByQuery),
		failDisable,
		// Empty required fields block submission but the prior error is stale.
		chromedp.Click(`form[action="/ui/account/password"] button`, chromedp.ByQuery),
		chromedp.WaitNotPresent(`#flash .banner-error`, chromedp.ByQuery),
		failDisable,
		chromedp.Click(`[data-open-dialog="regen-codes"]`, chromedp.ByQuery),
		chromedp.WaitVisible(`#regen-codes[open]`, chromedp.ByQuery),
		chromedp.Evaluate(`!!document.querySelector('#flash .banner-error')`, &stale),
		chromedp.Click(`#regen-codes button[type=submit]`, chromedp.ByQuery),
		chromedp.WaitVisible(`#page pre.conf`, chromedp.ByQuery),
		chromedp.Evaluate(`document.documentElement.scrollWidth > window.innerWidth`, &overflow),
	); err != nil {
		t.Fatal(err)
	}
	if stale || overflow {
		t.Fatalf("old error on next dialog = %t, horizontal overflow = %t", stale, overflow)
	}
}

// TestBrowserPageDoesNotNestInItself: an account action re-renders the whole
// page. Without the #page retarget htmx swaps that response into the posting
// form, and the entire account page appears a second time, nested inside one of
// its own panels.
func TestBrowserPageDoesNotNestInItself(t *testing.T) {
	ctx, _ := browserPage(t, 1280, 900)

	var h1s, qrs int
	if err := chromedp.Run(ctx,
		chromedp.Click(`form[action="/ui/account/totp/enroll"] button`, chromedp.ByQuery),
		chromedp.WaitVisible(`img.qr`, chromedp.ByQuery),
		chromedp.Evaluate(`document.querySelectorAll('h1').length`, &h1s),
		chromedp.Evaluate(`document.querySelectorAll('img.qr').length`, &qrs),
	); err != nil {
		t.Fatalf("enrollment did not render: %v", err)
	}
	if h1s != 1 {
		t.Fatalf("found %d <h1> after an account action, want 1 — "+
			"the page rendered inside itself (the response was swapped into the posting form)", h1s)
	}
	if qrs != 1 {
		t.Fatalf("found %d enrollment QRs, want 1", qrs)
	}
}
