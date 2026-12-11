package webui

import (
	"html/template"
	"strings"
	"testing"
)

// render is what the templates do with the tokens: each token's Text goes
// through html/template's normal escaping.
func render(t *testing.T, text string) string {
	t.Helper()
	tmpl := template.Must(template.New("x").Funcs(template.FuncMap{"hl": highlight}).
		Parse(`{{range hl .}}<span class="s-{{.Class}}">{{.Text}}</span>{{end}}`))
	var b strings.Builder
	if err := tmpl.Execute(&b, text); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

// classOf returns the class the highlighter gave to the token whose text is
// exactly want, or "" if no token has that text.
func classOf(tokens []synToken, want string) string {
	for _, tk := range tokens {
		if tk.Text == want {
			return tk.Class
		}
	}
	return "<no such token>"
}

func TestHighlightClassifiesRouterOSLines(t *testing.T) {
	tokens := highlight("/ip firewall filter\nadd action=drop chain=input comment=\"drop the rest\"\n# a comment")

	if got := classOf(tokens, "/ip firewall filter"); got != "path" {
		t.Errorf("section path classified as %q", got)
	}
	if got := classOf(tokens, "add"); got != "cmd" {
		t.Errorf("command classified as %q", got)
	}
	if got := classOf(tokens, "action"); got != "prop" {
		t.Errorf("property name classified as %q", got)
	}
	if got := classOf(tokens, "drop"); got != "val" {
		t.Errorf("value classified as %q", got)
	}
	if got := classOf(tokens, `"drop the rest"`); got != "str" {
		t.Errorf("quoted value (with its spaces) classified as %q", got)
	}
	if got := classOf(tokens, "# a comment"); got != "comment" {
		t.Errorf("comment classified as %q", got)
	}
}

// TestHighlightRoundTripsTheText: a highlighter that loses or reorders a
// character is worse than none — this text is the config an operator is about
// to apply to a router, and they are reading it to decide whether to.
func TestHighlightRoundTripsTheText(t *testing.T) {
	for _, in := range []string{
		"/ip firewall filter\nadd action=drop chain=input\n",
		"/system/ntp/client/set servers=10.0.0.1,10.0.0.2",
		"set [find name=wg0] disabled=no\n\n  indented=yes",
		"[Interface]\nPrivateKey = abc=\nAddress = 10.99.0.2/32\n",
		"comment=\"unterminated\n/ip pool",
		"",
	} {
		var b strings.Builder
		for _, tk := range highlight(in) {
			b.WriteString(tk.Text)
		}
		if b.String() != in {
			t.Errorf("highlight(%q) reassembles to %q", in, b.String())
		}
	}
}

// TestHighlightCannotInjectMarkup: the tokens are data, and the template
// escapes each one. A config containing HTML must render inert — snapshots are
// device output, and a device is not a trusted author.
func TestHighlightCannotInjectMarkup(t *testing.T) {
	out := render(t, `add comment="<script>alert(1)</script>" name=<img src=x onerror=1>`)
	if strings.Contains(out, "<script>") || strings.Contains(out, "<img") {
		t.Fatalf("highlighter emitted live markup:\n%s", out)
	}
	if !strings.Contains(out, "&lt;script&gt;") {
		t.Fatalf("expected the markup escaped, got:\n%s", out)
	}
}

// TestHighlightLeavesOddLinesAlone: a lexer that guesses wrong is worse than
// one that shrugs. Anything it does not recognize must come back as plain text.
func TestHighlightLeavesOddLinesAlone(t *testing.T) {
	for _, tk := range highlight("just some prose that is not config at all") {
		if tk.Class != "" && tk.Class != "val" && tk.Class != "prop" {
			t.Fatalf("prose token %q was given class %q", tk.Text, tk.Class)
		}
	}
}
