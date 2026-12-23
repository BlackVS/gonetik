//go:build browser

package webui

import (
	"context"
	"fmt"
	"github.com/BlackVS/gonetik/internal/edition"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/BlackVS/gonetik/internal/selfupdate"
	"github.com/chromedp/chromedp"
	"github.com/chromedp/chromedp/kb"
)

func TestBrowserGonetikUpgrade(t *testing.T) {
	for _, width := range []int64{1280, 390} {
		t.Run(fmt.Sprint(width), func(t *testing.T) {
			h, fake := upgradeUI(t)
			fake.status.Preview.Candidate.Release.Edition = edition.Current().Name
			fake.status.Preview.Candidate.Release.Notes = "### Added\n- `" + strings.Repeat("x", 500) + "`\n" + strings.Repeat("- A release note\n", 90)
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == "POST" {
					t.Logf("POST %s htmx=%q", r.URL.Path, r.Header.Get("HX-Request"))
				}
				h.ServeHTTP(w, r)
			}))
			defer server.Close()
			options := append(chromedp.DefaultExecAllocatorOptions[:], chromedp.NoSandbox)
			allocator, stopAllocator := chromedp.NewExecAllocator(context.Background(), options...)
			defer stopAllocator()
			browser, stopBrowser := chromedp.NewContext(allocator)
			defer stopBrowser()
			ctx, cancel := context.WithTimeout(browser, time.Minute)
			defer cancel()
			var gap float64
			var clean, dirty, restored, overflow bool
			if err := chromedp.Run(ctx,
				chromedp.EmulateViewport(width, 844), chromedp.Navigate(server.URL+"/ui/admin?tab=instance"),
				chromedp.WaitVisible(`#upgrade-settings`, chromedp.ByQuery),
				chromedp.Evaluate(`document.querySelector('#upgrade-custom-source summary').getBoundingClientRect().top -
					document.querySelector('#upgrade-settings select[name=source]').getBoundingClientRect().bottom`, &gap),
				chromedp.Evaluate(`document.querySelector('#upgrade-source-save').disabled && !document.querySelector('.upgrade-saved-action button').disabled`, &clean),
				chromedp.Click(`#upgrade-custom-source summary`, chromedp.ByQuery),
				chromedp.SendKeys(`#upgrade-settings input[name=repository]`, "-changed", chromedp.ByQuery),
				chromedp.Evaluate(`!document.querySelector('#upgrade-source-save').disabled && document.querySelector('.upgrade-saved-action button').disabled && !document.querySelector('#upgrade-unsaved').hidden`, &dirty),
				chromedp.Evaluate(`(()=>{let input=document.querySelector('#upgrade-settings input[name=repository]');input.value='https://forge.example.test/owner/repo';input.dispatchEvent(new Event('input',{bubbles:true}));})()`, nil),
				chromedp.Evaluate(`document.querySelector('#upgrade-source-save').disabled && !document.querySelector('.upgrade-saved-action button').disabled`, &restored),
				chromedp.Evaluate(`document.documentElement.scrollWidth>window.innerWidth`, &overflow),
			); err != nil {
				t.Fatal(err)
			}
			if gap < 0 || gap > 16 {
				t.Errorf("advanced settings gap = %.1fpx, want 0–16px", gap)
			}
			if !clean || !dirty || !restored || overflow {
				t.Fatalf("controls/layout: clean=%v dirty=%v restored=%v overflow=%v", clean, dirty, restored, overflow)
			}
			var layout, scroll bool
			if err := chromedp.Run(ctx,
				chromedp.Evaluate(`!document.querySelector('.upgrade-changelog').open && !document.querySelector('.upgrade-saved-action [name=edition],.upgrade-saved-action [name=target]') && (innerWidth<900 || Math.abs(document.querySelector('.upgrade-actions button').getBoundingClientRect().top-document.querySelector('.upgrade-actions a').getBoundingClientRect().top)<3)`, &layout),
				chromedp.Click(".upgrade-changelog summary", chromedp.ByQuery),
				chromedp.WaitVisible(".upgrade-notes", chromedp.ByQuery),
				chromedp.Evaluate(`document.querySelector('.upgrade-notes').scrollIntoView({block:'center',behavior:'instant'})`, nil),
				chromedp.Focus(".upgrade-changelog summary", chromedp.ByQuery),
				chromedp.KeyEvent(kb.Tab),
				chromedp.Poll(`document.activeElement.matches('.upgrade-notes')`, nil, chromedp.WithPollingTimeout(3*time.Second)),
				chromedp.Evaluate(`document.activeElement.scrollBy(0,100)`, nil),
				chromedp.Poll(`document.querySelector('.upgrade-notes').scrollTop>0`, nil, chromedp.WithPollingTimeout(3*time.Second)),
				chromedp.Evaluate(`(()=>{const n=document.querySelector('.upgrade-notes');return n.clientHeight<=innerHeight*.4+1 && n.scrollWidth<=n.clientWidth && document.documentElement.scrollWidth<=innerWidth})()`, &scroll),
				chromedp.Click(".upgrade-changelog summary", chromedp.ByQuery),
			); err != nil || !layout || !scroll {
				t.Fatalf("preview layout=%v scroll=%v err=%v", layout, scroll, err)
			}
			if dir := os.Getenv("GONETIK_UPGRADE_SCREENSHOTS"); dir != "" {
				var screenshot []byte
				if err := chromedp.Run(ctx, chromedp.FullScreenshot(&screenshot, 90)); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("upgrade-%d.png", width)), screenshot, 0600); err != nil {
					t.Fatal(err)
				}
			}
			var confirmationText string
			if err := chromedp.Run(ctx,
				chromedp.Click(`form[action="/ui/admin/upgrade/apply"] button`, chromedp.ByQuery),
				chromedp.WaitVisible(`dialog[open]`, chromedp.ByQuery),
				chromedp.Text(`dialog[open]`, &confirmationText, chromedp.ByQuery),
				chromedp.Click(`dialog[open] button[type=button]`, chromedp.ByQuery),
			); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(confirmationText, "rollback") {
				t.Fatal("missing rollback notice")
			}
			fake.mu.Lock()
			calls := fake.applied
			fake.mu.Unlock()
			if calls != 0 {
				t.Fatal("cancel started an upgrade")
			}
			if err := chromedp.Run(ctx,
				chromedp.Click(`form[action="/ui/admin/upgrade/apply"] button`, chromedp.ByQuery),
				chromedp.WaitVisible(`dialog[open]`, chromedp.ByQuery),
				chromedp.Click(`dialog[open] button[type=submit]`, chromedp.ByQuery),
				chromedp.WaitVisible(`[data-upgrade-phase=upgrading]`, chromedp.ByQuery),
			); err != nil {
				t.Fatal(err)
			}
			fake.mu.Lock()
			fake.failReads = 1
			fake.status.Busy = false
			fake.status.Phase = "completed"
			fake.status.Operation = &selfupdate.Operation{Version: "v0.9.0", Phase: "completed"}
			calls = fake.applied
			fake.mu.Unlock()
			if calls != 1 {
				t.Fatalf("expected one upgrade, got %d", calls)
			}
			if err := chromedp.Run(ctx, chromedp.WaitVisible(`[data-upgrade-phase=completed]`, chromedp.ByQuery)); err != nil {
				t.Fatal("did not reconnect after interruption: ", err)
			}
			var location string
			if err := chromedp.Run(ctx, chromedp.Location(&location)); err != nil {
				t.Fatal(err)
			}
			if location != server.URL+"/ui/admin?tab=instance" {
				t.Fatalf("upgrade navigated away from instance settings: %s", location)
			}
		})
	}
}

func TestBrowserUpgradeSourcePreset(t *testing.T) {
	if binaryEdition() != "Community" {
		t.Skip("Community preset only")
	}
	for _, width := range []int64{1280, 390} {
		t.Run(fmt.Sprint(width), func(t *testing.T) {
			h, fake := upgradeUI(t)
			server := httptest.NewServer(h)
			defer server.Close()
			allocator, stop := chromedp.NewExecAllocator(context.Background(), append(chromedp.DefaultExecAllocatorOptions[:], chromedp.NoSandbox)...)
			defer stop()
			browser, closeBrowser := chromedp.NewContext(allocator)
			defer closeBrowser()
			ctx, cancel := context.WithTimeout(browser, time.Minute)
			defer cancel()
			var collapsed, dirty, clean, overflow bool
			if err := chromedp.Run(ctx, chromedp.EmulateViewport(width, 844), chromedp.Navigate(server.URL+"/ui/admin?tab=instance"), chromedp.WaitVisible(`#upgrade-settings`, chromedp.ByQuery),
				chromedp.Evaluate(`!document.querySelector('#upgrade-custom-source').open`, &collapsed),
				chromedp.Evaluate(`(()=>{let f=document.querySelector('#upgrade-settings');f.elements.source.value='community';f.elements.source.dispatchEvent(new Event('change',{bubbles:true}));})()`, nil),
				chromedp.Evaluate(`document.querySelector('#upgrade-custom-source').hidden && !document.querySelector('#upgrade-source-save').disabled && document.querySelector('.upgrade-saved-action button').disabled && document.querySelector('#upgrade-settings').elements.token.disabled`, &dirty),
				chromedp.Click(`#upgrade-source-save`, chromedp.ByQuery),
				chromedp.WaitReady(`#upgrade-settings input[name=revision][value="2"]`, chromedp.ByQuery),
				chromedp.Evaluate(`document.querySelector('#upgrade-settings').elements.source.value==='community' && document.querySelector('#upgrade-source-save').disabled && document.querySelector('#upgrade-settings').elements.repository.disabled`, &clean),
				chromedp.Evaluate(`document.documentElement.scrollWidth>window.innerWidth`, &overflow),
			); err != nil {
				t.Fatal(err)
			}
			if err := chromedp.Run(ctx,
				chromedp.Evaluate(`(()=>{const f=document.querySelector('#upgrade-settings');f.elements.source.value='custom';f.elements.source.dispatchEvent(new Event('change',{bubbles:true}));})()`, nil),
				chromedp.WaitVisible(`#upgrade-custom-source input[name=repository]`, chromedp.ByQuery),
				chromedp.SendKeys(`#upgrade-custom-source input[name=repository]`, "-test", chromedp.ByQuery),
				chromedp.Poll(`document.querySelector('#upgrade-settings').elements.repository.value.includes('-test')`, nil, chromedp.WithPollingTimeout(3*time.Second)),
			); err != nil {
				t.Fatal(err)
			}
			if !collapsed || !dirty || !clean || overflow {
				t.Fatalf("collapsed=%v dirty=%v clean=%v overflow=%v", collapsed, dirty, clean, overflow)
			}
			fake.mu.Lock()
			saved := fake.savedSettings
			fake.mu.Unlock()
			if saved.Token != "" || !saved.ClearToken || saved.URL != communityUpgradeRepository {
				t.Fatal("public preset retained custom credentials")
			}
			if dir := os.Getenv("GONETIK_UPGRADE_SCREENSHOTS"); dir != "" {
				var shot []byte
				if err := chromedp.Run(ctx, chromedp.FullScreenshot(&shot, 90)); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("source-%d.png", width)), shot, 0600); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}

func TestBrowserTLSRotation(t *testing.T) {
	for _, width := range []int64{1280, 390} {
		t.Run(fmt.Sprint(width), func(t *testing.T) {
			h, calls, _ := tlsUI(t)
			server := httptest.NewServer(h)
			defer server.Close()
			allocator, stop := chromedp.NewExecAllocator(context.Background(), append(chromedp.DefaultExecAllocatorOptions[:], chromedp.NoSandbox)...)
			defer stop()
			browser, closeBrowser := chromedp.NewContext(allocator)
			defer closeBrowser()
			ctx, cancel := context.WithTimeout(browser, time.Minute)
			defer cancel()
			var overflow, separated bool
			var image []byte
			if err := chromedp.Run(ctx,
				chromedp.EmulateViewport(width, 844),
				chromedp.Navigate(server.URL+"/ui/admin?tab=instance"),
				chromedp.WaitVisible("#instance-backup", chromedp.ByQuery),
				chromedp.Evaluate(`(() => {
 const cards = [...document.querySelectorAll(".instance-sections > section")];
 return cards.length === 3 && cards.every((card, i) => {
   const style = getComputedStyle(card);
   const gap = i ? card.getBoundingClientRect().top - cards[i-1].getBoundingClientRect().bottom : 0;
   return parseFloat(style.borderTopWidth) > 0 && (!i || gap >= 16);
 });
})()`, &separated),
				chromedp.Navigate(server.URL+"/ui/admin?tab=certificates"),
				chromedp.WaitVisible("#instance-tls button", chromedp.ByQuery),
				chromedp.Evaluate("document.documentElement.scrollWidth>window.innerWidth", &overflow),
				chromedp.Screenshot("#instance-tls", &image, chromedp.ByQuery),
				chromedp.Click("#instance-tls button", chromedp.ByQuery),
				chromedp.WaitVisible("dialog[open]", chromedp.ByQuery),
				chromedp.Click("dialog[open] button[type=submit]", chromedp.ByQuery),
				chromedp.WaitVisible("#tls-requested", chromedp.ByQuery),
			); err != nil {
				t.Fatal(err)
			}
			if dir := os.Getenv("GONETIK_UPGRADE_SCREENSHOTS"); dir != "" {
				if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("tls-%d.png", width)), image, 0600); err != nil {
					t.Fatal(err)
				}
			}
			if !separated {
				t.Fatal("instance sections need separate borders and vertical gaps")
			}
			if overflow || calls.Load() != 1 {
				t.Fatalf("overflow %v, calls %d", overflow, calls.Load())
			}
		})
	}
}

func TestBrowserTLSMethods(t *testing.T) {
	h, calls, p := tlsUI(t)
	p.ID = ""
	server := httptest.NewServer(h)
	defer server.Close()
	allocator, stop := chromedp.NewExecAllocator(context.Background(), append(chromedp.DefaultExecAllocatorOptions[:], chromedp.NoSandbox)...)
	defer stop()
	ctx, cancel := chromedp.NewContext(allocator)
	defer cancel()
	ctx, finish := context.WithTimeout(ctx, time.Minute)
	defer finish()
	for _, width := range []int64{390, 1280} {
		var options int
		if err := chromedp.Run(ctx, chromedp.EmulateViewport(width, 844), chromedp.Navigate(server.URL+"/ui/admin?tab=certificates"), chromedp.WaitVisible(".tls-methods", chromedp.ByQuery), chromedp.Evaluate(`document.querySelectorAll(".tls-methods input[type=radio]").length`, &options)); err != nil {
			t.Fatal(err)
		}
		if edition.Current().Name == "community" {
			if options != 0 {
				t.Fatal("paid methods in Community")
			}
			continue
		}
		if options != 4 {
			t.Fatal("missing TLS options")
		}
		for _, m := range []string{"dns-01", "http-01", "provided", "self"} {
			var ok bool
			if err := chromedp.Run(ctx, chromedp.Click(".tls-methods input[value="+m+"]", chromedp.ByQuery), chromedp.WaitVisible(".tls-"+m, chromedp.ByQuery), chromedp.Evaluate(`Array.from(document.querySelectorAll(".tls-guide")).filter(n=>n.offsetHeight).length===1 && document.documentElement.scrollWidth<=innerWidth`, &ok)); err != nil {
				t.Fatal(err)
			}
			if !ok || calls.Load() != 0 {
				t.Fatal("unexpected TLS method layout or confirmation", m)
			}
		}
	}
}

func TestBrowserUpgradeSourceValidation(t *testing.T) {
	for _, width := range []int64{1280, 390} {
		t.Run(fmt.Sprint(width), func(t *testing.T) {
			h, fake := upgradeUI(t)
			fake.status = selfupdate.Status{Phase: "ready"}
			var posts atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodPost && r.URL.Path == "/ui/admin/upgrade/source" {
					posts.Add(1)
				}
				h.ServeHTTP(w, r)
			}))
			defer server.Close()
			allocator, stop := chromedp.NewExecAllocator(context.Background(), append(chromedp.DefaultExecAllocatorOptions[:], chromedp.NoSandbox)...)
			defer stop()
			browser, closeBrowser := chromedp.NewContext(allocator)
			defer closeBrowser()
			ctx, cancel := context.WithTimeout(browser, time.Minute)
			defer cancel()
			if err := chromedp.Run(ctx, chromedp.EmulateViewport(width, 844), chromedp.Navigate(server.URL+"/ui/admin?tab=instance"), chromedp.WaitVisible("#upgrade-settings", chromedp.ByQuery)); err != nil {
				t.Fatal(err)
			}
			if binaryEdition() == "Community" {
				if err := chromedp.Run(ctx, chromedp.Evaluate(`(()=>{const f=document.getElementById('upgrade-settings'); f.elements.source.value='custom'; f.elements.source.dispatchEvent(new Event('change',{bubbles:true}));})()`, nil),
					chromedp.WaitVisible("#upgrade-custom-source input[name=repository]", chromedp.ByQuery),
					chromedp.Click("#upgrade-custom-source summary", chromedp.ByQuery)); err != nil {
					t.Fatal(err)
				}
			}
			const field = "#upgrade-custom-source input[name=repository]"
			for _, bad := range []string{"", "invalid"} {
				if bad != "" {
					if err := chromedp.Run(ctx, chromedp.SendKeys(field, bad, chromedp.ByQuery), chromedp.Click("#upgrade-custom-source summary", chromedp.ByQuery)); err != nil {
						t.Fatal(err)
					}
				}
				var visible bool
				if err := chromedp.Run(ctx,
					chromedp.Click("#upgrade-source-save", chromedp.ByQuery),
					chromedp.Evaluate(`(() => {
 const details = document.getElementById("upgrade-custom-source");
 const input = details.querySelector("[name=repository]");
 const rect = input.getBoundingClientRect();
 return details.open && document.activeElement === input && !!input.validationMessage &&
   rect.width > 0 && rect.top >= 0 && rect.bottom <= innerHeight &&
   document.documentElement.scrollWidth <= innerWidth;
 })()`, &visible),
				); err != nil {
					t.Fatal(err)
				}
				if !visible || posts.Load() != 0 {
					t.Fatalf("invalid repository %q: visible=%v posts=%d", bad, visible, posts.Load())
				}
			}
			const valid = "https://mirror.example.test/owner/repo"
			if err := chromedp.Run(ctx,
				chromedp.Evaluate(`document.querySelector("#upgrade-custom-source input[name=repository]").select()`, nil),
				chromedp.SendKeys(field, valid, chromedp.ByQuery),
				chromedp.Click("#upgrade-source-save", chromedp.ByQuery),
				chromedp.WaitReady(`#upgrade-settings input[name=revision][value="1"]`, chromedp.ByQuery)); err != nil {
				t.Fatal(err)
			}
			fake.mu.Lock()
			defer fake.mu.Unlock()
			if posts.Load() != 1 || fake.savedSettings.URL != valid {
				t.Fatalf("expected one corrected save, got %d posts and URL %q", posts.Load(), fake.savedSettings.URL)
			}
		})
	}
}

func TestBrowserUpgradeSourceWithoutScripts(t *testing.T) {
	for _, width := range []int64{1280, 390} {
		t.Run(fmt.Sprint(width), func(t *testing.T) {
			h, fake := upgradeUI(t)
			var posts atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Security-Policy", "script-src 'none'")
				if r.Method == http.MethodPost && r.URL.Path == "/ui/admin/upgrade/source" {
					posts.Add(1)
				}
				h.ServeHTTP(w, r)
			}))
			defer server.Close()
			allocator, stop := chromedp.NewExecAllocator(context.Background(), append(chromedp.DefaultExecAllocatorOptions[:], chromedp.NoSandbox)...)
			defer stop()
			browser, closeBrowser := chromedp.NewContext(allocator)
			defer closeBrowser()
			ctx, cancel := context.WithTimeout(browser, 30*time.Second)
			defer cancel()
			const summary = "#upgrade-custom-source summary"
			const field = "#upgrade-custom-source input[name=repository]"
			const hint = "#upgrade-custom-source summary .repository-error"
			replace := func(value string) chromedp.Tasks {
				return chromedp.Tasks{
					chromedp.Click(summary, chromedp.ByQuery),
					chromedp.Evaluate(`document.getElementById("upgrade-settings").elements.repository.select()`, nil),
					chromedp.SendKeys(field, value, chromedp.ByQuery),
					chromedp.Click(summary, chromedp.ByQuery),
				}
			}
			var visible bool
			if err := chromedp.Run(ctx, chromedp.EmulateViewport(width, 844),
				chromedp.Navigate(server.URL+"/ui/admin?tab=instance"),
				chromedp.WaitVisible(summary, chromedp.ByQuery),
				chromedp.Evaluate(`!!document.querySelector("#upgrade-custom-source summary .repository-error")?.offsetWidth`, &visible)); err != nil {
				t.Fatal(err)
			}
			if visible {
				t.Fatal("unexpected warning for saved URL")
			}
			if err := chromedp.Run(ctx, replace("invalid"),
				chromedp.Click("#upgrade-source-save", chromedp.ByQuery),
				chromedp.Evaluate(`(()=>{
 const d=document.getElementById("upgrade-custom-source");
 const hint=d.querySelector("summary .repository-error");
 return !d.open && !!hint && hint.offsetWidth>0 && hint.innerText.includes("Repository URL") &&
 document.documentElement.scrollWidth<=innerWidth;
 })()`, &visible),
			); err != nil {
				t.Fatal(err)
			}
			if !visible || posts.Load() != 0 {
				t.Fatalf("collapsed hint visible=%v, posts=%d", visible, posts.Load())
			}
			const valid = "https://mirror.example.test/owner/repo"
			if err := chromedp.Run(ctx, replace(valid),
				chromedp.WaitNotVisible(hint, chromedp.ByQuery),
				chromedp.Click("#upgrade-source-save", chromedp.ByQuery),
				chromedp.WaitReady(`#upgrade-settings input[name=revision][value="2"]`, chromedp.ByQuery)); err != nil {
				t.Fatal(err)
			}
			fake.mu.Lock()
			defer fake.mu.Unlock()
			if posts.Load() != 1 || fake.savedSettings.URL != valid {
				t.Fatal("expected one corrected native save")
			}
		})
	}
}
