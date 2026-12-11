//go:build browser

package webui

import (
	"context"
	"fmt"
	"reflect"
	"testing"

	"github.com/chromedp/chromedp"

	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
)

func TestBrowserAdminGroups(t *testing.T) {
	for _, width := range []int64{1280, 390} {
		t.Run(fmt.Sprint(width), func(t *testing.T) {
			var st *sqlite.Store
			var groupID int64
			ctx, _ := browserOpen(t, width, 1000, "/ui/admin", func(s *sqlite.Store) {
				st = s
				for _, name := range []string{"edge-router", "core,router"} {
					if _, err := s.CreateDevice(context.Background(), domain.Device{Name: name, Address: "192.0.2.1"}); err != nil {
						t.Fatal(err)
					}
				}
				g, err := s.CreateGroup(context.Background(), "Home routers", true)
				if err != nil {
					t.Fatal(err)
				}
				groupID = g
				if err := s.AddGroupMember(context.Background(), g, 1); err != nil {
					t.Fatal(err)
				}
			})
			var options []string
			var layoutOK bool
			if err := chromedp.Run(ctx,
				chromedp.Evaluate(`Array.from(document.querySelector('#group-device-`+fmt.Sprint(groupID)+`').options, o => o.value)`, &options),
				chromedp.Evaluate(`(()=>{const card=document.querySelector('#group-`+fmt.Sprint(groupID)+`').getBoundingClientRect(); const form=document.querySelector('.group-create');const box=form.querySelector('[name=canary]').getBoundingClientRect();const name=form.querySelector('[name=name]').getBoundingClientRect();const add=document.querySelector('#group-`+fmt.Sprint(groupID)+` .group-members button').getBoundingClientRect();return card.right<=innerWidth && card.left>=0 && (innerWidth>600 ? Math.abs(box.top+box.height/2-name.top-name.height/2)<1 : true)})()`, &layoutOK),
			); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(options, []string{"", "core,router"}) || !layoutOK {
				t.Fatalf("options=%v, layoutOK=%v", options, layoutOK)
			}
			if _, err := chromedp.RunResponse(ctx,
				chromedp.SendKeys(`.group-create [name=name]`, "Test canary", chromedp.ByQuery),
				chromedp.Click(`.group-create label.check`, chromedp.ByQuery),
				chromedp.Click(`.group-create button`, chromedp.ByQuery),
			); err != nil {
				t.Fatal(err)
			}
			groups, err := st.ListExplicitGroups(context.Background())
			if err != nil || len(groups) != 2 || groups[1].Name != "Test canary" || !groups[1].IsCanary {
				t.Fatalf("caption did not submit canary flag: groups=%v, err=%v", groups, err)
			}
			if _, err := chromedp.RunResponse(ctx,
				chromedp.SetValue(`#group-device-`+fmt.Sprint(groupID)+``, "core,router", chromedp.ByQuery),
				chromedp.Click(`#group-`+fmt.Sprint(groupID)+` .group-members button`, chromedp.ByQuery),
			); err != nil {
				t.Fatal(err)
			}
			members, err := st.GroupDeviceIDs(context.Background(), groupID)
			if err != nil || len(members) != 2 || !members[2] {
				t.Fatalf("selected device was not added: members=%v, err=%v", members, err)
			}
			var allMembers bool
			if err := chromedp.Run(ctx,
				chromedp.Evaluate(`document.querySelector('#group-device-`+fmt.Sprint(groupID)+`').textContent.includes('All devices are members') && document.querySelector('#group-`+fmt.Sprint(groupID)+` .group-members button').disabled`, &allMembers),
			); err != nil {
				t.Fatal(err)
			}
			confirmBrowserAction(t, ctx, chromedp.SetValue(`#delete-group`, fmt.Sprint(groups[1].ID), chromedp.ByQuery), chromedp.Click(`.group-delete button`, chromedp.ByQuery))
			groups, err = st.ListExplicitGroups(context.Background())
			if !allMembers || err != nil || len(groups) != 1 || groups[0].Members != 2 {
				t.Fatalf("all-member state or delete failed: allMembers=%v groups=%v err=%v", allMembers, groups, err)
			}

			var visible bool
			if err := chromedp.Run(ctx, chromedp.Evaluate(`document.querySelector('#group-`+fmt.Sprint(groupID)+` .group-member-list').textContent.includes('core,router') && document.querySelector('#group-`+fmt.Sprint(groupID)+` a[href="/ui/devices/2"]') !== null && document.querySelector('.group-delete button').disabled && !document.querySelector('#group-`+fmt.Sprint(groupID)+` .btn-danger')`, &visible)); err != nil {
				t.Fatal(err)
			}
			if !visible {
				t.Fatal("members or separated deletion controls missing")
			}
			confirmBrowserAction(t, ctx, chromedp.Click(`#group-`+fmt.Sprint(groupID)+` button[aria-label="Remove core,router from group"]`, chromedp.ByQuery))
			members, err = st.GroupDeviceIDs(context.Background(), groupID)
			if err != nil || len(members) != 1 || members[2] {
				t.Fatalf("removal failed: %v %v", members, err)
			}
			if err := chromedp.Run(ctx, chromedp.Evaluate(`Array.from(document.querySelector('#group-device-`+fmt.Sprint(groupID)+`').options, o => o.value)`, &options)); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(options, []string{"", "core,router"}) {
				t.Fatalf("removed device not available: %v", options)
			}
			if _, err := chromedp.RunResponse(ctx, chromedp.SetValue(`#group-device-`+fmt.Sprint(groupID)+``, "core,router", chromedp.ByQuery), chromedp.Click(`#group-`+fmt.Sprint(groupID)+` .group-members button`, chromedp.ByQuery)); err != nil {
				t.Fatal(err)
			}
			members, err = st.GroupDeviceIDs(context.Background(), groupID)
			if err != nil || len(members) != 2 {
				t.Fatalf("re-add failed: %v %v", members, err)
			}
		})
	}
}

func TestBrowserAdminGroupsEmptyFleet(t *testing.T) {
	var groupID int64
	ctx, _ := browserOpen(t, 390, 1000, "/ui/admin", func(s *sqlite.Store) {
		var err error
		groupID, err = s.CreateGroup(context.Background(), "Empty group", false)
		if err != nil {
			t.Fatal(err)
		}
	})
	var empty bool
	if err := chromedp.Run(ctx, chromedp.Evaluate(`document.querySelector('#group-device-`+fmt.Sprint(groupID)+`').disabled && document.querySelector('#group-device-`+fmt.Sprint(groupID)+`').textContent.includes('No devices available') && document.querySelector('#group-`+fmt.Sprint(groupID)+` .group-members button').disabled`, &empty)); err != nil {
		t.Fatal(err)
	}
	if !empty {
		t.Fatal("empty fleet should explain and disable membership controls")
	}
}
