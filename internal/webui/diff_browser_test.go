//go:build browser

package webui

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/chromedp/chromedp"
	"github.com/chromedp/chromedp/kb"

	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/snapshot"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
)

func TestBrowserRawDiffLineEndings(t *testing.T) {
	const oldRaw = "# fixture\r\n/interface list\r\nadd name=OLD\r\n\r\n# <script>alert(1)</script>\r\n"
	newRaw := strings.ReplaceAll(strings.Replace(oldRaw, "name=OLD", "name=NEW", 1), "\r\n", "\n")
	for _, width := range []int64{1280, 390} {
		t.Run(fmt.Sprint(width), func(t *testing.T) {
			var st *sqlite.Store
			ctx, base := browserOpen(t, width, 900, "/ui/diff?old=1&new=2&syntax=0", func(s *sqlite.Store) {
				st = s
				id, err := s.CreateDevice(context.Background(), domain.Device{Name: "diff-fixture", Address: "192.0.2.1"})
				if err != nil {
					t.Fatal(err)
				}
				for i, raw := range []string{oldRaw, newRaw} {
					_, err = s.InsertSnapshot(context.Background(), domain.ConfigSnapshot{DeviceID: id, TakenAt: time.Now(), SHA256: fmt.Sprint(i)}, snapshot.Compress(raw), snapshot.Compress(strings.ReplaceAll(raw, "\r\n", "\n")))
					if err != nil {
						t.Fatal(err)
					}
				}
			})
			for _, view := range []struct{ syntax, want string }{
				{"0", "@@ -1,5 +1,5 @@\n# fixture\n/interface list\n-add name=OLD\n+add name=NEW\n\n# <script>alert(1)</script>\n"},
				{"1", "/interface list\n-add name=OLD\n+add name=NEW\n"},
			} {
				var text string
				var injected, regularRows bool
				var fragments []string
				if err := chromedp.Run(ctx,
					chromedp.Navigate(base+"/ui/diff?old=1&new=2&syntax="+view.syntax),
					chromedp.WaitVisible("pre.diff", chromedp.ByQuery),
					chromedp.Evaluate(`Array.from(document.querySelectorAll("pre.diff .d-fragment"), e=>e.textContent)`, &fragments),
					chromedp.Evaluate(`Array.from(document.querySelectorAll('pre.diff > span'), row => row.textContent).join('\n') + '\n'`, &text),
					chromedp.Evaluate(`document.querySelector('pre.diff script') !== null`, &injected),
					chromedp.Evaluate(`(()=>{const rows=Array.from(document.querySelectorAll('pre.diff > span'));const height=parseFloat(getComputedStyle(rows[0]).lineHeight);return rows.every((row,i)=>Math.abs(row.getBoundingClientRect().height-height)<1 && (!i || Math.abs(row.getBoundingClientRect().top-rows[i-1].getBoundingClientRect().bottom)<1))})()`, &regularRows),
				); err != nil {
					t.Fatal(err)
				}
				if strings.Join(fragments, "|") != "OLD|NEW" {
					t.Fatalf("fragment emphasis: %q", fragments)
				}
				if text != view.want || injected || !regularRows {
					t.Fatalf("syntax=%s: text=%q, injected=%v, regularRows=%v", view.syntax, text, injected, regularRows)
				}
				for _, theme := range []string{"light", "dark"} {
					var visible bool
					if err := chromedp.Run(ctx,
						chromedp.Evaluate(fmt.Sprintf(`document.documentElement.dataset.theme=%q`, theme), nil),
						chromedp.Evaluate(`Array.from(document.querySelectorAll('.d-fragment')).every(e=>getComputedStyle(e).textDecorationLine.includes('underline') && getComputedStyle(e).backgroundColor !== 'rgba(0, 0, 0, 0)')`, &visible),
					); err != nil {
						t.Fatal(err)
					}
					if !visible {
						t.Fatal("fragment emphasis not visible")
					}
					if dir := os.Getenv("GONETIK_DIFF_EVIDENCE_DIR"); dir != "" {
						var png []byte
						if err := chromedp.Run(ctx, chromedp.FullScreenshot(&png, 90)); err != nil {
							t.Fatal(err)
						}
						if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("fragments-%d-%s-%s.png", width, view.syntax, theme)), png, 0600); err != nil {
							t.Fatal(err)
						}
					}
				}

			}
			for i, want := range []string{oldRaw, newRaw} {
				rawZ, _, err := st.SnapshotBlobs(context.Background(), int64(i+1))
				if err != nil {
					t.Fatal(err)
				}
				got, err := snapshot.Decompress(rawZ)
				if err != nil || got != want {
					t.Fatalf("stored export %d changed: %v", i+1, err)
				}
			}
		})
	}
}

func TestBrowserDiffContentAndCrossingEntries(t *testing.T) {
	const path = "/ip firewall address-list\n"
	const a = "add address=192.0.2.1 list=alpha"
	const b = "add address=192.0.2.2 list=beta"
	const c = "add address=192.0.2.3 list=alpha"
	const d = "add address=192.0.2.0 list=beta"
	for _, width := range []int64{1280, 390} {
		t.Run(fmt.Sprint(width), func(t *testing.T) {
			ctx, base := browserOpen(t, width, 900, "/ui/diff", func(s *sqlite.Store) {
				id, err := s.CreateDevice(context.Background(), domain.Device{Name: "diff-content", Address: "192.0.2.1"})
				if err != nil {
					t.Fatal(err)
				}
				for i, raw := range []string{
					"-- old\r\n--<script>before</script>\r\n",
					"++ new\n++<script>after</script>\n",
					path + a + "\n" + b + "\n", path + c + "\n" + d + "\n",
				} {
					z := snapshot.Compress(raw)
					_, err = s.InsertSnapshot(context.Background(), domain.ConfigSnapshot{DeviceID: id, TakenAt: time.Now(), SHA256: fmt.Sprint(i)}, z, z)
					if err != nil {
						t.Fatal(err)
					}
				}
			})
			for _, tc := range []struct {
				query, want string
				unordered   bool
			}{
				{"old=1&new=2&syntax=0", "--- old\n---<script>before</script>\n+++ new\n+++<script>after</script>", false},
				{"old=3&new=4&syntax=1", "-" + a + "\n-" + b + "\n+" + d + "\n+" + c, true},
			} {
				var text string
				var injected, marked bool
				if err := chromedp.Run(ctx,
					chromedp.Navigate(base+"/ui/diff?"+tc.query),
					chromedp.WaitVisible("pre.diff", chromedp.ByQuery),
					chromedp.Evaluate(`Array.from(document.querySelectorAll("pre.diff > .d-add, pre.diff > .d-del"), e=>e.textContent).join("\n")`, &text),
					chromedp.Evaluate(`!!document.querySelector("pre.diff script")`, &injected),
					chromedp.Evaluate(`!!document.querySelector("pre.diff .d-fragment")`, &marked),
				); err != nil {
					t.Fatal(err)
				}
				if text != tc.want || injected || (tc.unordered && marked) {
					t.Errorf("%s: rows=%q, injected=%v, fragments=%v", tc.query, text, injected, marked)
				}
			}
		})
	}
}

func TestBrowserDiffRouterSelection(t *testing.T) {
	for _, width := range []int64{1280, 390} {
		t.Run(fmt.Sprint(width), func(t *testing.T) {
			ctx, base := browserOpen(t, width, 900, "/ui/diff?syntax=0", func(st *sqlite.Store) {
				for i, count := range []int{2, 3, 1, 0, 3} {
					id, err := st.CreateDevice(context.Background(), domain.Device{Name: fmt.Sprintf("router-%d", i+1), Address: fmt.Sprintf("192.0.2.%d", i+1)})
					if err != nil {
						t.Fatal(err)
					}
					for j := 0; j < count; j++ {
						text := fmt.Sprintf("/system identity\nset name=router-%d-version-%d\n", i, j)
						_, err = st.InsertSnapshot(context.Background(), domain.ConfigSnapshot{DeviceID: id, TakenAt: time.Now().Add(time.Duration(j) * time.Minute), Sensitive: i == 4 && j == 1, SHA256: fmt.Sprint(i, j)}, snapshot.Compress(text), snapshot.Compress(text))
						if err != nil {
							t.Fatal(err)
						}
					}
				}
			})
			expect := func(first, second, old, new string) chromedp.Action {
				return chromedp.Poll(fmt.Sprintf(`document.querySelector('[name=first_device]').value===%q && document.querySelector('[name=second_device]').value===%q && document.querySelector('#old-snap').value===%q && document.querySelector('#new-snap').value===%q`, first, second, old, new), nil)
			}
			choose := func(name, value string) chromedp.Action {
				return chromedp.Evaluate(fmt.Sprintf(`(()=>{const e=document.querySelector('[name=%s]');e.value=%q;e.dispatchEvent(new Event('change',{bubbles:true}))})()`, name, value), nil)
			}
			var loadingLocked bool
			if err := chromedp.Run(ctx,
				expect("1", "1", "1", "2"),
				chromedp.Evaluate(`(()=>{const e=document.querySelector('[name=first_device]');e.value='2';e.dispatchEvent(new Event('change',{bubbles:true}));return Array.from(document.querySelectorAll('.diff-pick select, .diff-pick input, .diff-pick button')).every(e=>e.disabled)})()`, &loadingLocked), expect("2", "2", "4", "5"),
				choose("second_device", "1"), expect("2", "1", "4", "2"),
				chromedp.Click(`.diff-pick button.btn-primary`, chromedp.ByQuery),
				chromedp.WaitVisible(`pre.diff`, chromedp.ByQuery),
				expect("2", "1", "4", "2"),
				chromedp.Poll(`location.search.includes('syntax=0') && !document.querySelector('[name=syntax][type=checkbox]').checked`, nil),
				choose("first_device", "3"), expect("3", "3", "", "6"),
				chromedp.Poll(`document.querySelector('#diff-picker-note').textContent.includes('Two snapshots')`, nil),
				choose("second_device", "1"), expect("3", "1", "6", "2"),
				choose("second_device", "3"), expect("3", "3", "", "6"),
				chromedp.Poll(`document.querySelector('#diff-picker-note').textContent.includes('Two snapshots')`, nil),
				choose("first_device", "5"), expect("5", "5", "7", "9"),
				chromedp.Poll(`['old-snap','new-snap'].every(id=>document.getElementById(id).selectedOptions[0].textContent.includes('Plain') && document.getElementById(id).options[1].textContent.includes('Sensitive'))`, nil),
				choose("first_device", "4"), expect("4", "4", "", ""),
				chromedp.Poll(`document.querySelector('#diff-picker-note').textContent.includes('no configuration snapshots')`, nil),
				choose("first_device", "2"), expect("2", "2", "4", "5"),
			); err != nil {
				t.Fatal(err)
			}
			// Repeated mode changes must keep the selected pair and one URL flag.
			for _, mode := range []string{"1", "0", "1", "0"} {
				if _, err := chromedp.RunResponse(ctx,
					chromedp.Click(`[name=syntax][type=checkbox]`, chromedp.ByQuery),
					chromedp.Click(`.diff-pick button.btn-primary`, chromedp.ByQuery),
				); err != nil {
					t.Fatal(err)
				}
				if err := chromedp.Run(ctx,
					chromedp.Poll(fmt.Sprintf(`(()=>{const q=new URLSearchParams(location.search);return q.getAll('syntax').length===1 && q.get('syntax')===%q && !q.has('syntax_form')})()`, mode), nil),
					expect("2", "2", "4", "5"),
					chromedp.WaitVisible(`pre.diff`, chromedp.ByQuery),
				); err != nil {
					t.Fatal(err)
				}
			}
			if !loadingLocked {
				t.Fatal("picker allowed edits while snapshot selection was loading")
			}
			if err := chromedp.Run(ctx,
				chromedp.Focus(`#diff-first-device`, chromedp.ByQuery),
				chromedp.KeyEvent(kb.ArrowDown), expect("3", "3", "", "6"),
				chromedp.Poll(`document.activeElement.id==='diff-first-device'`, nil),
				chromedp.KeyEvent(kb.ArrowDown), expect("4", "4", "", ""),
				chromedp.Poll(`document.activeElement.id==='diff-first-device'`, nil),
				choose("first_device", "2"), expect("2", "2", "4", "5"),
				chromedp.Focus(`#diff-second-device`, chromedp.ByQuery),
				chromedp.KeyEvent(kb.ArrowUp), expect("2", "1", "4", "2"),
				chromedp.Poll(`document.activeElement.id==='diff-second-device'`, nil),
				chromedp.KeyEvent(kb.ArrowDown), expect("2", "2", "4", "5"),
				chromedp.Poll(`document.activeElement.id==='diff-second-device'`, nil),
			); err != nil {
				t.Fatal(err)
			}
			var overflow bool
			if err := chromedp.Run(ctx, chromedp.Evaluate(`document.documentElement.scrollWidth>innerWidth`, &overflow)); err != nil || overflow {
				t.Fatalf("overflow=%v error=%v", overflow, err)
			}
			if dir := os.Getenv("GONETIK_DIFF_EVIDENCE_DIR"); dir != "" {
				var png []byte
				if err := chromedp.Run(ctx, chromedp.FullScreenshot(&png, 90)); err != nil {
					t.Fatal(err)
				}
				if err := os.MkdirAll(dir, 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("diff-%d.png", width)), png, 0600); err != nil {
					t.Fatal(err)
				}
			}
			// Changing only the right router must not replace an explicit left baseline.
			if err := chromedp.Run(ctx,
				chromedp.Navigate(base+"/ui/diff?old=5&new=2&syntax=0"), expect("2", "1", "5", "2"),
				choose("second_device", "2"), expect("2", "2", "5", "5"),
				choose("new", "3"),
				chromedp.Click(`.diff-pick button.btn-primary`, chromedp.ByQuery),
				expect("2", "2", "5", "3"),
				chromedp.WaitVisible(`pre.diff`, chromedp.ByQuery),
			); err != nil {
				t.Fatal(err)
			}
			// Explicit links retain deliberate ordering, including older snapshots.
			if err := chromedp.Run(ctx, chromedp.Navigate(base+"/ui/diff?old=5&new=3&syntax=0"), expect("2", "2", "5", "3"), chromedp.WaitVisible(`pre.diff`, chromedp.ByQuery)); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestBrowserDiffWholeWords(t *testing.T) {
	const old = "/routing ospf area\nadd name=backbone\n/user group\nadd name=monitor policy=\"ssh,ftp,read,!reboot\"\n/interface ethernet\nset mtu=1500\n"
	next := strings.ReplaceAll(strings.ReplaceAll(strings.ReplaceAll(old, "backbone", "area172"), "ssh,ftp,read,!reboot", "ssh,ftp,reboot,read"), "1500", "1501")
	for _, width := range []int64{1280, 390} {
		t.Run(fmt.Sprint(width), func(t *testing.T) {
			ctx, base := browserOpen(t, width, 900, "/ui/diff?old=1&new=2&syntax=0", func(st *sqlite.Store) {
				id, err := st.CreateDevice(context.Background(), domain.Device{Name: "word-diff-fixture", Address: "192.0.2.1"})
				if err != nil {
					t.Fatal(err)
				}
				for i, text := range []string{old, next} {
					_, err := st.InsertSnapshot(context.Background(), domain.ConfigSnapshot{DeviceID: id, TakenAt: time.Now(), SHA256: fmt.Sprint(i)}, snapshot.Compress(text), snapshot.Compress(text))
					if err != nil {
						t.Fatal(err)
					}
				}
			})
			for _, selection := range []string{"old=1&new=2", "old=2&new=1"} {
				for _, syntax := range []string{"0", "1"} {
					var marked string
					if err := chromedp.Run(ctx,
						chromedp.Navigate(base+"/ui/diff?"+selection+"&syntax="+syntax),
						chromedp.WaitVisible("pre.diff", chromedp.ByQuery),
						chromedp.Evaluate(`Array.from(document.querySelectorAll('pre.diff > span')).map(row=>Array.from(row.querySelectorAll('.d-fragment'), e=>e.textContent).join('')).filter(Boolean).sort().join('|')`, &marked),
					); err != nil {
						t.Fatal(err)
					}
					if marked != "!reboot|1500|1501|area172|backbone|reboot" {
						t.Fatalf("syntax %s emphasis %q", syntax, marked)
					}
					if dir := os.Getenv("GONETIK_DIFF_EVIDENCE_DIR"); dir != "" {
						var png []byte
						if err := chromedp.Run(ctx, chromedp.FullScreenshot(&png, 90)); err != nil {
							t.Fatal(err)
						}
						if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("words-%d-%s.png", width, syntax)), png, 0600); err != nil {
							t.Fatal(err)
						}
					}
				}
			}
		})
	}
}
