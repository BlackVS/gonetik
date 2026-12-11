package blob

import (
	"bytes"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestDiscardReservedExactFiles(t *testing.T) {
	s := newStore(t)
	id := strings.Repeat("a", 32)
	p := s.path(id)
	if e := os.MkdirAll(filepath.Dir(p), 0700); e != nil {
		t.Fatal(e)
	}
	for _, name := range []string{p, p + ".tmp", p + ".other"} {
		if e := os.WriteFile(name, []byte("synthetic"), 0600); e != nil {
			t.Fatal(e)
		}
	}
	for _, bad := range []string{"", "../" + id, strings.ToUpper(id), strings.Repeat("z", 32)} {
		if e := s.DiscardReserved(bad); e == nil {
			t.Fatal("invalid reservation accepted")
		}
	}
	if e := s.DiscardReserved(id); e != nil {
		t.Fatal(e)
	}
	for _, name := range []string{p, p + ".tmp"} {
		if _, e := os.Stat(name); !os.IsNotExist(e) {
			t.Fatal("reserved file survived", e)
		}
	}
	if _, e := os.Stat(p + ".other"); e != nil {
		t.Fatal("unrelated file removed", e)
	}
	if e := s.DiscardReserved(id); e != nil {
		t.Fatal("absent retry", e)
	}
	if e := os.Mkdir(p+".tmp", 0700); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(p, []byte("preserve"), 0600); e != nil {
		t.Fatal(e)
	}
	if e := s.DiscardReserved(id); e == nil {
		t.Fatal("directory accepted")
	}
	if _, e := os.Stat(p); e != nil {
		t.Fatal("continued after refusal", e)
	}
}

func TestBlobReadbackBoundsScryptWork(t *testing.T) {
	s := newStore(t)
	id := strings.Repeat("b", 32)
	if _, e := s.Put(id, strings.NewReader("synthetic")); e != nil {
		t.Fatal(e)
	}
	raw, e := os.ReadFile(s.path(id))
	if e != nil {
		t.Fatal(e)
	}
	// 19 is one above what earlier versions wrote: a reader that derives it has a raised ceiling.
	changed := bytes.Replace(raw, []byte(" "+strconv.Itoa(WriteWorkFactor)+"\n"), []byte(" 19\n"), 1)
	if bytes.Equal(raw, changed) {
		t.Fatal("fixture work factor missing")
	}
	if e := os.WriteFile(s.path(id), changed, 0600); e != nil {
		t.Fatal(e)
	}
	if e := s.Get(id, &bytes.Buffer{}); e == nil || !strings.Contains(e.Error(), "too large") {
		t.Fatal("work bound not enforced", e)
	}
}
