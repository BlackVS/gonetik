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
