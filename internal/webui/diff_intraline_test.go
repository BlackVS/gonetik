package webui

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestDiffFragments(t *testing.T) {
	for _, tc := range []struct{ name, old, next, del, add string }{
		{"value", "add interface=ether10 list=LAN", "add interface=ether10 list=GUEST", "LAN", "GUEST"},
		{"separate edits", "set mtu=1500 comment=AAAA", "set mtu=9000 comment=ZZZZ", "1500AAAA", "9000ZZZZ"},
		{"insert", "set name=router", "set name=router-office", "router", "router-office"},
		{"delete", "set name=router-office", "set name=router", "router-office", "router"},
		{"unicode", "set comment=Київ", "set comment=Львів", "Київ", "Львів"},
		{"area", "set area=backbone cost=10", "set area=area172 cost=10", "backbone", "area172"},
		{"digits", "set mtu=1500", "set mtu=1501", "1500", "1501"},
		{"address", "set address=192.0.2.1/24", "set address=192.0.2.2/24", "192.0.2.1/24", "192.0.2.2/24"},
		{"neighbors", `set comment="same backbone same"`, `set comment="same area172 same"`, "backbone", "area172"},
		{"policy", `add name=gonetik-backup policy="ssh,ftp,read,write,policy,test,sensitive,!local,!telnet,!reboot,!winbox,!password,!web,!sniff,!api,!romon,!rest-api"`, `add name=gonetik-backup policy="ssh,ftp,reboot,read,write,policy,test,sensitive,!local,!telnet,!winbox,!password,!web,!sniff,!api,!romon,!rest-api"`, "!reboot", "reboot"},
		{"policy reverse", `add name=monitor policy="ssh,ftp,reboot,read"`, `add name=monitor policy="ssh,ftp,read,!reboot"`, "reboot", "!reboot"},
		{"list shift", "set dst-port=22,80", "set dst-port=80,8080", "22", "8080"},
		{"operator", `:if ($a > 5) do={ :log info "x" }`, `:if ($a < 5) do={ :log info "x" }`, ">", "<"},
		{"whole line", "abcdefgh", "XYZ12345", "", ""},
		{"command prefix", "add name=AAAAAA", "add other=ZZZZZZZZZZ", "", ""},
		{"long line", strings.Repeat("x", 4097), strings.Repeat("x", 4096) + "y", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			lines := []diffLine{configLine("del", "-", tc.old), configLine("add", "+", tc.next)}
			highlightDiffFragments(lines)
			for i, want := range []string{tc.del, tc.add} {
				var text, marked strings.Builder
				for _, token := range lines[i].Tokens {
					if !utf8.ValidString(token.Text) {
						t.Fatal("split a Unicode character")
					}
					text.WriteString(token.Text)
					if token.Changed {
						marked.WriteString(token.Text)
					}
				}
				if text.String() != lines[i].Text {
					t.Fatal("changed rendered text")
				}
				if marked.String() != want {
					t.Fatalf("side %d: emphasized %q, want %q", i, marked.String(), want)
				}
			}
		})
	}
}

func TestDiffFragmentsDoNotPairAcrossBoundaries(t *testing.T) {
	for _, middle := range []diffLine{{Class: "ctx"}, {Class: "path"}, {Class: "hunk"}, configLine("add", "+", "an unrelated extra line")} {
		lines := []diffLine{configLine("del", "-", "add name=OLD"), middle, configLine("add", "+", "add name=NEW")}
		highlightDiffFragments(lines)
		for _, line := range lines {
			for _, token := range line.Tokens {
				if token.Changed {
					t.Fatal("paired an ambiguous block")
				}
			}
		}
	}
}

func TestDiffFragmentBlockContext(t *testing.T) {
	// An unordered section is sorted independently on each side. A hunk
	// carries positional information even when preceded by a section path.
	lines := []diffLine{{Class: "path"}}
	block := []diffLine{
		configLine("del", "-", "set name=first mtu=1500"),
		configLine("del", "-", "set name=second mtu=1500"),
		configLine("add", "+", "set name=first mtu=1400"),
		configLine("add", "+", "set name=second mtu=1400"),
	}
	lines = append(lines, block...)
	lines = append(lines, diffLine{Class: "path"}, diffLine{Class: "hunk"})
	lines = append(lines, block...)
	lines = append(lines, diffLine{Class: "path"}, block[0], block[2])
	highlightDiffFragments(lines)
	for i, line := range lines {
		if line.Mark == "" {
			continue
		}
		var changed string
		for _, tok := range line.Tokens {
			if tok.Changed {
				changed += tok.Text
			}
		}
		want := ""
		if i > len(block) {
			want = map[string]string{"-": "1500", "+": "1400"}[line.Mark]
		}
		if changed != want {
			t.Errorf("row %d: marked %q, want %q", i, changed, want)
		}
	}
}

func TestDiffFragmentsWorkBounds(t *testing.T) {
	var oversized []diffLine
	for range 65 {
		oversized = append(oversized, configLine("del", "-", "set name=OLD"))
	}
	for range 65 {
		oversized = append(oversized, configLine("add", "+", "set name=NEW"))
	}
	highlightDiffFragments(oversized)
	for _, line := range oversized {
		for _, token := range line.Tokens {
			if token.Changed {
				t.Fatal("annotated oversized block")
			}
		}
	}
	var lines []diffLine
	for range 2049 {
		lines = append(lines, configLine("del", "-", "set name=OLD"), configLine("add", "+", "set name=NEW"), diffLine{Class: "ctx"})
	}
	highlightDiffFragments(lines)
	marked := 0
	for _, line := range lines {
		for _, token := range line.Tokens {
			if token.Changed {
				marked++
			}
		}
	}
	if marked != 4096 {
		t.Fatalf("emphasized %d tokens beyond bounded pairs", marked)
	}
}
