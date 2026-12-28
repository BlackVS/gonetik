package webui

import (
	"reflect"
	"strings"
	"testing"
)

func TestUnifiedHeaderLookalikes(t *testing.T) {
	const hunk = "@@ -1 +1 @@\n--- old\n+++ new\n"
	for _, prefix := range []string{"", "--- old\n+++ new\n"} {
		for _, ending := range []string{"\n", "\r\n"} {
			rows := classifyUnified(strings.ReplaceAll(prefix+hunk, "\n", ending), nil)
			if len(rows) != 3 || rows[0].Class != "hunk" ||
				rows[1].Class != "del" || rows[1].Text != "-- old" ||
				rows[2].Class != "add" || rows[2].Text != "++ new" {
				t.Fatalf("unexpected unified rows: %#v", rows)
			}
		}
	}
}

func TestClassifyUnifiedLineEndings(t *testing.T) {
	const unified = "--- old\n+++ new\n@@ -1,3 +1,3 @@\n /interface list\n-add name=OLD\n+add name=NEW\n \n"
	want := []struct{ class, mark, text string }{
		{"hunk", "", "@@ -1,3 +1,3 @@"},
		{"ctx", "", "/interface list"},
		{"del", "-", "add name=OLD"},
		{"add", "+", "add name=NEW"},
		{"ctx", "", ""},
	}
	lf := classifyUnified(unified, nil)
	crlf := classifyUnified(strings.ReplaceAll(unified, "\n", "\r\n"), nil)
	if !reflect.DeepEqual(lf, crlf) {
		t.Fatal("CRLF and LF diffs produce different display lines or tokens")
	}
	if len(lf) != len(want) {
		t.Fatalf("got %d lines, want %d", len(lf), len(want))
	}
	for i, line := range lf {
		w := want[i]
		if line.Class != w.class || line.Mark != w.mark || line.Text != w.text {
			t.Fatalf("line %d: got %#v, want %#v", i, line, w)
		}
	}
}
