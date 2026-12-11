package webui

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/BlackVS/gonetik/internal/domain"
)

// A release chain is not a query parameter. gonetik writes it to the router
// with `/system/package/update/set channel=...` and it STAYS there, so every
// surface that accepts one is writing persistent state to a live device. These
// tests cover the three places that can do it from the web UI.

// No chain posted to the device update endpoint may reach the device.
//
// The form used to post the device's CURRENT chain in a hidden field, and the
// handler validated it against the four chains this page offers — so a device
// legitimately moved to `upgrade` (the one-way v6 to v7 crossing, set from the
// CLI) got HTTP 400 on every update attempt, permanently, because the rejected
// POST consumes the one-shot confirm intent.
//
// The fix was to stop reading a chain at all rather than to widen what this
// page will write, so the property to hold is behavioural: whatever is posted,
// the planned campaign carries no chain. Asserting on the template instead
// would guard a failure that is no longer reachable — with the handler
// ignoring the field, re-adding it breaks nothing — while missing the
// reintroduction that would matter, which is the handler reading it again.
func TestNoPostedChainReachesTheDeviceUpdatePlan(t *testing.T) {
	h, st := testUI(t)
	ctx := context.Background()
	id, err := st.CreateDevice(ctx, domain.Device{Name: "r1", Address: "x"})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h)
	defer srv.Close()

	post := func(body string) *http.Response {
		req, _ := http.NewRequest(http.MethodPost,
			fmt.Sprintf("%s/ui/devices/%d/update", srv.URL, id), strings.NewReader(body))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("HX-Request", "true")
		req.Header.Set("X-CSRF-Token", "csrf-test")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}

	// `upgrade` specifically: it is a real chain the CLI sets for a v6 to v7
	// crossing but this page does not offer, so it catches BOTH reintroductions
	// — validation coming back (the device is refused and no campaign is
	// planned) and the plumbing coming back (the campaign carries it). A chain
	// the page offers, like `testing`, would pass a reinstated validator
	// silently.
	form := url.Values{"target": {"7.24.2"}, "channel": {"upgrade"}}
	body := readBody(post(form.Encode()))
	_, rest, found := strings.Cut(body, `name="intent" value="`)
	if !found {
		t.Fatalf("no confirm dialog for a device update:\n%s", body)
	}
	intent, _, _ := strings.Cut(rest, `"`)
	if strings.Contains(body, "release chain") {
		t.Errorf("the dialog promises a chain switch this handler will not perform:\n%s", body)
	}

	form.Set("intent", intent)
	readBody(post(form.Encode()))

	camps, _, err := st.ListCampaignsPage(ctx, 50, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(camps) != 1 {
		t.Fatalf("want exactly one planned campaign, got %d", len(camps))
	}
	if camps[0].Channel != "" {
		t.Errorf("the planned campaign carries chain %q: it would be written to the router with "+
			"`/system/package/update/set` and stay there", camps[0].Channel)
	}
}

// The chain a campaign carries is written to EVERY device in it, so "run this
// campaign" must not silently also mean "move 200 routers to long-term".
func TestChainNoteDisclosesTheSwitchAndOnlyWhenThereIsOne(t *testing.T) {
	if got := chainNote("it", ""); got != "" {
		t.Errorf("chainNote with no chain = %q, want empty: a dialog that announces a switch "+
			"every time is one operators learn to click through", got)
	}
	got := chainNote("every device in it", "long-term")
	if !strings.Contains(got, "long-term") || !strings.Contains(got, "every device in it") {
		t.Errorf("chainNote = %q, want it to name both the chain and who it happens to", got)
	}
}

// campaignCreate refuses a chain this surface will not write. Before this, the
// form field was free text that went straight into the plan.
func TestCampaignCreateRejectsAnUnofferedChain(t *testing.T) {
	h, st := testUI(t)
	srv := httptest.NewServer(h)
	defer srv.Close()
	ctx := context.Background()
	if _, err := st.CreateDevice(ctx, domain.Device{Name: "r1", Address: "x"}); err != nil {
		t.Fatal(err)
	}

	create := func(chain string) *http.Response {
		form := url.Values{
			"name": {"c-" + chain}, "target_version": {"7.24.2"},
			"devices": {"r1"}, "channel": {chain},
		}
		req, _ := http.NewRequest(http.MethodPost, srv.URL+"/ui/campaigns", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("X-CSRF-Token", "csrf-test")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}

	// A typo is the realistic case, and the damaging one: it reaches the
	// device as `set channel=stabel` and stays there.
	resp := create("stabel")
	body := readBody(resp)
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("a typo'd chain was accepted (status %d) and planned into a campaign that writes it "+
			"to every device", resp.StatusCode)
	}
	if !strings.Contains(body, "stable") {
		t.Errorf("the refusal should name the chains that ARE accepted: %q", body)
	}

	// And the guard must not block the ordinary case.
	resp = create("long-term")
	readBody(resp)
	if resp.StatusCode == http.StatusBadRequest {
		t.Error("long-term was refused: the guard is rejecting a chain this surface offers")
	}
	camps, _, err := st.ListCampaignsPage(ctx, 50, 0)
	if err != nil {
		t.Fatal(err)
	}
	var planned []string
	for _, c := range camps {
		planned = append(planned, c.Name+"/"+c.Channel)
	}
	if len(camps) != 1 || camps[0].Channel != "long-term" {
		t.Errorf("planned campaigns = %v, want exactly one on long-term", planned)
	}
}

// The create form's picker must offer exactly what the handler accepts. A free
// text box with placeholder="stable" invited the typo the handler then refused,
// and a picker listing a chain the POST rejects is the same bug reversed.
func TestCampaignFormOffersOnlyChainsTheHandlerAccepts(t *testing.T) {
	h, _ := testUI(t)
	srv := httptest.NewServer(h)
	defer srv.Close()

	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/ui/campaigns", nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body := readBody(resp)

	_, sel, found := strings.Cut(body, `<select name="channel"`)
	if !found {
		t.Fatalf("the campaign form has no channel picker (a free-text field lets a typo through):\n%s", body)
	}
	sel, _, _ = strings.Cut(sel, "</select>")
	for _, c := range updateChannels {
		if !strings.Contains(sel, ">"+c+"<") {
			t.Errorf("the picker omits %q, which the handler accepts: %s", c, sel)
		}
	}
	// Nothing the handler would refuse — which, since updateChannels is
	// domain.PickableChains(), is also how a chain that is not safe to offer
	// (the one-way v6 to v7 crossing) is kept out. domain's own tests pin that
	// filter against the table; this one pins the PAGE against the handler.
	for _, c := range domain.ChainNames() {
		if strings.Contains(sel, ">"+c+"<") && !acceptableChain(c) {
			t.Errorf("the picker offers %q but the handler would refuse it", c)
		}
	}
}

// Checking for updates must never select a different release channel.
func TestCheckFormDefaultsToLeavingTheChainAlone(t *testing.T) {
	h, st := testUI(t)
	ctx := context.Background()
	id, err := st.CreateDevice(ctx, domain.Device{Name: "r1", Address: "x"})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h)
	defer srv.Close()

	req, _ := http.NewRequest(http.MethodGet,
		fmt.Sprintf("%s/ui/devices/%d/update-fragment", srv.URL, id), nil)
	req.Header.Set("HX-Request", "true")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body := readBody(resp)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("update fragment: status %d\n%s", resp.StatusCode, body)
	}

	checkForm, _, found := strings.Cut(body, "</form>")
	if !found || strings.Contains(checkForm, `name="channel"`) {
		t.Fatal("ordinary update check contains a channel selector")
	}
	if !strings.Contains(body, "Preview channel transition") || !strings.Contains(body, "without changing the router") {
		t.Fatal("separate read-only transition preview is missing")
	}
}
