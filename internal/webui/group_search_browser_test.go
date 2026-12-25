//go:build browser

package webui

import (
	"context"
	"fmt"
	"testing"

	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
	"github.com/chromedp/chromedp"
	"github.com/chromedp/chromedp/kb"
)

func TestBrowserGroupMemberSearch(t *testing.T) {
	for _, width := range []int64{1280, 390} {
		t.Run(fmt.Sprint(width), func(t *testing.T) {
			var st *sqlite.Store
			var groupIDs []int64
			ctx, _ := browserOpen(t, width, 1000, "/ui/admin", func(s *sqlite.Store) {
				st = s
				for _, name := range []string{"Fleet", "Other"} {
					g, err := s.CreateGroup(context.Background(), name, false)
					if err != nil {
						t.Fatal(err)
					}
					groupIDs = append(groupIDs, g)
				}
				for n := 1; n <= 40; n++ {
					id, err := s.CreateDevice(context.Background(), domain.Device{Name: fmt.Sprintf("router-%02d", n), Address: "192.0.2.1"})
					if err != nil {
						t.Fatal(err)
					}
					if err := s.AddGroupMember(context.Background(), groupIDs[0], id); err != nil {
						t.Fatal(err)
					}
				}
				if err := s.AddGroupMember(context.Background(), groupIDs[1], 1); err != nil {
					t.Fatal(err)
				}
			})
			check := func(js string) {
				t.Helper()
				var ok bool
				if err := chromedp.Run(ctx, chromedp.Evaluate(js, &ok)); err != nil {
					t.Fatal(err)
				}
				if !ok {
					var state string
					chromedp.Run(ctx, chromedp.Evaluate(`JSON.stringify({query:document.querySelector("#group-search-`+fmt.Sprint(groupIDs[0])+`").value,count:document.querySelectorAll("#group-`+fmt.Sprint(groupIDs[0])+` li:not([hidden])").length,status:document.querySelector("#group-`+fmt.Sprint(groupIDs[0])+` .group-search-count").textContent})`, &state))
					t.Fatalf("browser assertion failed: %s; state=%s", js, state)
				}
			}
			check(`(()=>{const c=document.querySelector('#group-` + fmt.Sprint(groupIDs[0]) + `'),s=c.querySelector('.group-member-scroll');return s.clientHeight<=320 && s.scrollHeight>s.clientHeight && s.tabIndex===0 && !s.contains(c.querySelector('.group-heading')) && !s.contains(c.querySelector('.group-controls')) && c.getBoundingClientRect().right<=innerWidth && !c.querySelector('.group-search').hidden})()`)
			region := fmt.Sprintf("#group-%d .group-member-scroll", groupIDs[0])
			if err := chromedp.Run(ctx,
				chromedp.Focus(region, chromedp.ByQuery),
				// Chrome can deliver End before the focused region has painted
				// and leave it at the top. Allow a frame to render between callbacks.
				chromedp.PollFunction(`selector => new Promise(resolve => requestAnimationFrame(() =>
					requestAnimationFrame(() => resolve(document.activeElement.matches(selector)))))`,
					nil, chromedp.WithPollingArgs(region)),
				chromedp.KeyEvent(kb.End),
				chromedp.PollFunction(`selector => document.querySelector(selector).scrollTop > 0`, nil, chromedp.WithPollingArgs(region)),
			); err != nil {
				t.Fatal(err)
			}
			set := func(q string) {
				t.Helper()
				if err := chromedp.Run(ctx, chromedp.Evaluate(fmt.Sprintf(`(()=>{const field=document.querySelector('#group-search-`+fmt.Sprint(groupIDs[0])+`');field.value=%q;field.dispatchEvent(new Event('input',{bubbles:true}));})()`, q), nil)); err != nil {
					t.Fatal(err)
				}
			}

			if err := chromedp.Run(ctx, chromedp.SendKeys(`#group-search-`+fmt.Sprint(groupIDs[0])+``, " ROUTER-40 ", chromedp.ByQuery)); err != nil {
				t.Fatal(err)
			}
			check(`document.querySelectorAll('#group-` + fmt.Sprint(groupIDs[0]) + ` li:not([hidden])').length===1 && document.querySelector('#group-` + fmt.Sprint(groupIDs[0]) + ` li:not([hidden]) a').textContent==='router-40' && document.querySelector('#group-` + fmt.Sprint(groupIDs[0]) + ` .group-search-count').textContent==='1 of 40 members shown' && document.querySelectorAll('#group-` + fmt.Sprint(groupIDs[1]) + ` li:not([hidden])').length===1 && document.querySelector('#group-` + fmt.Sprint(groupIDs[0]) + ` .group-member-scroll').scrollTop===0`)
			set("nothing-matches")
			check(`document.querySelectorAll('#group-` + fmt.Sprint(groupIDs[0]) + ` li:not([hidden])').length===0 && !document.querySelector('#group-` + fmt.Sprint(groupIDs[0]) + ` .group-no-match').hidden && document.querySelector('.group-delete button').disabled`)
			set("")
			check(`document.querySelectorAll('#group-` + fmt.Sprint(groupIDs[0]) + ` li:not([hidden])').length===40 && document.querySelector('#group-` + fmt.Sprint(groupIDs[0]) + ` .group-no-match').hidden`)
			set("router-40")
			confirmBrowserAction(t, ctx, chromedp.Click(`#group-`+fmt.Sprint(groupIDs[0])+` li:not([hidden]) button`, chromedp.ByQuery))
			members, err := st.GroupDeviceIDs(context.Background(), groupIDs[0])
			if err != nil || len(members) != 39 || members[40] {
				t.Fatalf("removal after search: %v %v", members, err)
			}
			check(`document.querySelector('#group-` + fmt.Sprint(groupIDs[0]) + ` .group-search-count').textContent==='39 of 39 members shown' && document.querySelector('#group-device-` + fmt.Sprint(groupIDs[0]) + ` option[value="router-40"]')!==null`)
		})
	}
}
