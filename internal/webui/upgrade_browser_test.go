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
	"testing"
	"time"

	"github.com/BlackVS/gonetik/internal/selfupdate"
	"github.com/chromedp/chromedp"
	"github.com/chromedp/chromedp/kb"
)

func TestBrowserGonetikUpgrade(t *testing.T)        { testBrowserUpgrade(t, false) }
func TestBrowserGonetikHomeConversion(t *testing.T) { testBrowserUpgrade(t, true) }

func testBrowserUpgrade(t *testing.T, conversion bool) {
	for _, width := range []int64{1280, 390} {
		t.Run(fmt.Sprint(width), func(t *testing.T) {
			h, fake := upgradeUI(t)
			fake.status.Preview.Candidate.Release.Edition = "pro"
			fake.status.Preview.Candidate.Release.Notes = "### Added\n- `" + strings.Repeat("x", 500) + "`\n" + strings.Repeat("- A release note\n", 90)
			if conversion {
				fake.status.Preview.Candidate.Release.Edition = "home"
				fake.status.Preview.Candidate.Transition = &selfupdate.Transition{From: "pro", To: "home", Digest: strings.Repeat("a", 64), SuspendedSchedules: []string{"Weekly report", "External backup copies"}, StorageMonitors: 1, PendingWebhook: 3, PendingStorage: 4}
			}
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
			var clean, dirty, restored, overflow bool
			if err := chromedp.Run(ctx,
				chromedp.EmulateViewport(width, 844), chromedp.Navigate(server.URL+"/ui/admin?tab=instance"),
				chromedp.WaitVisible(`#upgrade-settings`, chromedp.ByQuery),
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
			if !clean || !dirty || !restored || overflow {
				t.Fatalf("controls/layout: clean=%v dirty=%v restored=%v overflow=%v", clean, dirty, restored, overflow)
			}
			var layout, scroll bool
			target := "pro"
			if conversion {
				target = "home"
			}
			if err := chromedp.Run(ctx,
				chromedp.Evaluate(`!document.querySelector('.upgrade-changelog').open && document.querySelector('select[name=edition]').value==='`+target+`' && (innerWidth<900 || Math.abs(document.querySelector('.upgrade-actions button').getBoundingClientRect().top-document.querySelector('.upgrade-actions a').getBoundingClientRect().top)<3)`, &layout),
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
				if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("upgrade-%d-conversion-%t.png", width, conversion)), screenshot, 0600); err != nil {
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
			if conversion && (!strings.Contains(confirmationText, "2 Pro schedules") || !strings.Contains(confirmationText, "suspended deliveries are not replayed")) {
				t.Fatal("conversion confirmation omitted consequences: ", confirmationText)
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

func TestBrowserUpgradeEditionSelection(t *testing.T) {
	h, fake := upgradeUI(t)
	server := httptest.NewServer(h)
	defer server.Close()
	allocator, stop := chromedp.NewExecAllocator(context.Background(), append(chromedp.DefaultExecAllocatorOptions[:], chromedp.NoSandbox)...)
	defer stop()
	browser, closeBrowser := chromedp.NewContext(allocator)
	defer closeBrowser()
	ctx, cancel := context.WithTimeout(browser, time.Minute)
	defer cancel()
	var initial string
	if err := chromedp.Run(ctx, chromedp.Navigate(server.URL+"/ui/admin?tab=instance"),
		chromedp.WaitVisible(`select[name=edition]`, chromedp.ByQuery),
		chromedp.Value(`select[name=edition]`, &initial, chromedp.ByQuery),
		chromedp.SetValue(`select[name=edition]`, "home", chromedp.ByQuery),
		chromedp.Click(`input[name=convert_home]`, chromedp.ByQuery),
		chromedp.Click(`form[action="/ui/admin/upgrade/check"] button`, chromedp.ByQuery),
		chromedp.WaitVisible(`#flash`, chromedp.ByQuery),
	); err != nil {
		t.Fatal(err)
	}
	if initial != "" {
		t.Fatal("default must keep installed edition")
	}
	fake.mu.Lock()
	defer fake.mu.Unlock()
	if fake.checkedEdition != "home" || fake.applied != 0 {
		t.Fatalf("selection=%q applied=%d", fake.checkedEdition, fake.applied)
	}
}

func TestBrowserUpgradeSourcePreset(t *testing.T) {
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
				chromedp.Evaluate(`!document.querySelector('#upgrade-source-save').disabled && document.querySelector('.upgrade-saved-action button').disabled && document.querySelector('#upgrade-settings').elements.token.disabled`, &dirty),
				chromedp.Click(`#upgrade-source-save`, chromedp.ByQuery),
				chromedp.WaitReady(`#upgrade-settings input[name=revision][value="2"]`, chromedp.ByQuery),
				chromedp.Evaluate(`document.querySelector('#upgrade-settings').elements.source.value==='community' && document.querySelector('#upgrade-source-save').disabled && document.querySelector('#upgrade-settings').elements.repository.disabled`, &clean),
				chromedp.Evaluate(`document.documentElement.scrollWidth>window.innerWidth`, &overflow),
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
