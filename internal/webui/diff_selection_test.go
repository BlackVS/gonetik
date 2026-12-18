package webui

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/snapshot"
)

func TestDiffExplicitRetainedSnapshotSelection(t *testing.T) {
	h, st := testUI(t)
	id, err := st.CreateDevice(context.Background(), domain.Device{Name: "retained", Address: "192.0.2.1"})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 52; i++ {
		text := fmt.Sprintf("/system identity\nset name=v%d\n", i)
		_, err = st.InsertSnapshot(context.Background(), domain.ConfigSnapshot{DeviceID: id, TakenAt: time.Now().Add(time.Duration(i) * time.Minute), SHA256: fmt.Sprint(i)}, snapshot.Compress(text), snapshot.Compress(text))
		if err != nil {
			t.Fatal(err)
		}
	}
	srv := httptest.NewServer(h)
	defer srv.Close()
	for _, query := range []string{"old=1&new=52&syntax=0", "old=52&new=1&syntax=1"} {
		resp, err := http.Get(srv.URL + "/ui/diff?" + query)
		if err != nil {
			t.Fatal(err)
		}
		body := readBody(resp)
		for side, id := range map[string]string{"old": strings.Split(strings.Split(query, "old=")[1], "&")[0], "new": strings.Split(strings.Split(query, "new=")[1], "&")[0]} {
			start := strings.Index(body, `id="`+side+`-snap"`)
			if start < 0 {
				t.Fatalf("missing %s picker", side)
			}
			control := strings.SplitN(body[start:], "</select>", 2)[0]
			if !strings.Contains(control, `value="`+id+`" selected`) {
				t.Fatalf("%s selection in %s: %s", side, query, control)
			}
		}
		if !strings.Contains(body, `<pre class="diff">`) {
			t.Fatal("missing comparison")
		}
	}
	// The non-JavaScript load button resets both snapshot choices despite the
	// previous form values, and returns a complete page without a stale diff.
	resp, err := http.Get(srv.URL + "/ui/diff?pick=first&first_device=1&old=1&new=2&syntax=0")
	if err != nil {
		t.Fatal(err)
	}
	body := readBody(resp)
	for _, want := range []string{`value="51" selected`, `value="52" selected`, `<html`} {
		if !strings.Contains(body, want) {
			t.Fatalf("fallback missing %s", want)
		}
	}
	if strings.Contains(body, `<pre class="diff">`) {
		t.Fatal("picker refresh retained stale comparison")
	}
}

func TestDiffSyntaxURLNormalization(t *testing.T) {
	h, _ := testUI(t)
	srv := httptest.NewServer(h)
	defer srv.Close()
	for _, tc := range []struct{ query, want string }{
		{"syntax=1&syntax=0&syntax=0", "1"},
		{"syntax=0&syntax=1", "0"},
		{"syntax_form=1&syntax=1", "1"},
		{"syntax_form=1", "0"},
	} {
		resp, err := http.Get(srv.URL + "/ui/diff?old=4&new=13&first_device=3&second_device=3&" + tc.query)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		q := resp.Request.URL.Query()
		if len(q["syntax"]) != 1 || q.Get("syntax") != tc.want || q.Has("syntax_form") || q.Get("old") != "4" || q.Get("new") != "13" || q.Get("first_device") != "3" || q.Get("second_device") != "3" {
			t.Fatalf("unexpected normalized URL: %s", resp.Request.URL)
		}
	}
}

func TestDiffExportModeHistory(t *testing.T) {
	h, st := testUI(t)
	ctx := context.Background()
	id, err := st.CreateDevice(ctx, domain.Device{Name: "router", Address: "x"})
	if err != nil {
		t.Fatal(err)
	}
	insert := func(sensitive bool) int64 {
		t.Helper()
		b := snapshot.Compress("/system identity\nset name=example\n")
		n, err := st.InsertSnapshot(ctx, domain.ConfigSnapshot{DeviceID: id, Sensitive: sensitive, Reason: "scheduled", SHA256: "demo"}, b, b)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	page := func(path string) string {
		t.Helper()
		r := httptest.NewRequest("GET", "/ui/"+path, nil)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != 200 {
			t.Fatalf("GET %s returned %d", path, w.Code)
		}
		return w.Body.String()
	}
	insert(true)
	insert(false)
	if strings.Contains(page("devices/1"), "diff vs previous") || !strings.Contains(page("diff"), "Select a snapshot") {
		t.Fatal("two distinct modes were auto-paired")
	}
	insert(true)
	insert(false)
	for _, path := range []string{"devices/1", "devices/1/snapshots-fragment"} {
		b := page(path)
		if strings.Count(b, "diff vs previous") != 2 || !strings.Contains(b, "old=1&new=3") || !strings.Contains(b, "old=2&new=4") {
			t.Errorf("wrong pairs on %s", path)
		}
	}
	if !strings.Contains(page("snapshots/3"), "old=1&new=3") {
		t.Error("wrong detail link")
	}
	for i := 0; i < 51; i++ {
		insert(true)
	}
	n := insert(false)
	link := fmt.Sprintf("old=4&new=%d", n)
	for _, path := range []string{"devices/1", "devices/1/snapshots-fragment", fmt.Sprintf("snapshots/%d", n)} {
		if !strings.Contains(page(path), link) {
			t.Errorf("missing off-page link on %s", path)
		}
	}
	for _, path := range []string{"diff", "diff?pick=first&first_device=1", "diff?" + link} {
		b := page(path)
		for _, needle := range []string{`value="4" selected>#4 · Plain`, `value="56" selected>#56 · Plain`, `#55 · Sensitive`} {
			if !strings.Contains(b, needle) {
				t.Errorf("%s missing %q", path, needle)
			}
		}
	}
}
