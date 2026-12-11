package webui

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html/template"
	"net/http"
	"net/url"
	"strconv"

	"github.com/BlackVS/gonetik/internal/domain"
)

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

// prettyJSON changes only display whitespace. Truncated evidence stays intact;
// callers still pass the returned string through html/template escaping.
func prettyJSON(s string) string {
	// Bound indentation before json.Indent allocates its expanded output.
	const limit = 16 << 10
	budget, depth := len(s), 0
	quoted, escaped := false, false
	if budget > limit {
		return s
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if quoted {
			if escaped {
				escaped = false
			} else if c == '\\' {
				escaped = true
			} else if c == '"' {
				quoted = false
			}
			continue
		}
		switch c {
		case '"':
			quoted = true
		case '{', '[':
			depth++
			budget += 1 + 2*depth
		case '}', ']':
			depth--
			if depth < 0 {
				return s
			}
			budget += 1 + 2*depth
		case ',':
			budget += 1 + 2*depth
		case ':':
			budget++
		}
		if budget > limit {
			return s
		}
	}
	var out bytes.Buffer
	if err := json.Indent(&out, []byte(s), "", "  "); err != nil {
		return s
	}
	return out.String()
}

// audit records a mutating UI action, mirroring the CLI/REST audit trail.
func (u *ui) audit(r *http.Request, action string, deviceID int64, detail string) {
	_ = u.Store.AppendAudit(r.Context(), domain.AuditEntry{
		Actor: session(r).Actor, Action: action, DeviceID: deviceID,
		Detail: detail, Mutating: true,
	})
}

// flash writes a small success banner fragment into #flash for an htmx
// request. app.js scrolls the slot into view (revealFlash), for the same
// reason as fail(): the banner sits at the top of the page, and one below the
// fold says nothing to the person who pressed the button.
//
// Without JS a bare banner fragment would become the entire document, so a
// plain form post is redirected to back (a caller-supplied path, never the
// Referer header — that is attacker-controlled) carrying the same message.
func (u *ui) flash(w http.ResponseWriter, r *http.Request, back, msg string) {
	if r.Header.Get("HX-Request") != "true" {
		u.flashRedirect(w, r, back, msg)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("HX-Retarget", "#flash")
	w.Header().Set("HX-Reswap", "innerHTML")
	fmt.Fprintf(w, `<div class="banner banner-ok">%s</div>`, template.HTMLEscapeString(msg))
}

// flashRedirect navigates (htmx or full) to path, carrying a one-shot success
// message. The message is held server-side and the URL carries only an opaque
// token: a reflected message — even escaped — is a phishing primitive, since
// it puts an attacker's words inside a trusted banner on a genuine page.
func (u *ui) flashRedirect(w http.ResponseWriter, r *http.Request, path, msg string) {
	if path == "" {
		path = "/ui/"
	}
	// Preserve validated list/tab state when the action returns to its page.
	current, currentErr := url.Parse(r.Header.Get("HX-Current-URL"))
	target, targetErr := url.Parse(path)
	if currentErr == nil && targetErr == nil && current.Host == r.Host && current.Path == target.Path {
		query := target.Query()
		for _, key := range []string{"tab", "page", "sort", "dir", "q", "status", "group"} {
			if !query.Has(key) && current.Query().Has(key) {
				query.Set(key, current.Query().Get(key))
			}
		}
		target.RawQuery = query.Encode()
		path = target.String()
	}
	if targetErr != nil {
		target = &url.URL{Path: "/ui/"}
	}
	if target.RawQuery != "" {
		target.RawQuery += "&"
	}
	target.RawQuery += "flash=" + u.flashes.Mint(msg)
	redirectSeeOther(w, r, target.String())
}

// pageWindow reads the 1-based ?page= param and returns the store window.
func pageWindow(r *http.Request, size int) (limit, offset, pageN int) {
	pageN, _ = strconv.Atoi(r.URL.Query().Get("page"))
	if pageN < 1 {
		pageN = 1
	}
	return size, (pageN - 1) * size, pageN
}

// pager feeds the shared prev/next pagination block. Query is the current
// query string: SSE-refresh hx-get URLs embed it so a fragment refetch lands
// on the page (and sort) being viewed, not page 1.
type pager struct {
	Page, Pages, Total int
	PrevURL, NextURL   string
	Query              string
}

// newPager builds the pager for the current request, preserving all other
// query params in the prev/next links.
func newPager(r *http.Request, pageN, size, total int) pager {
	return newPagerAt(r.URL.Path, r.URL.Query(), pageN, size, total)
}

// newPagerAt is newPager with an explicit link path, for pagers rendered
// from a fragment route whose links must target the parent page.
func newPagerAt(path string, q url.Values, pageN, size, total int) pager {
	pages := max((total+size-1)/size, 1)
	p := pager{Page: pageN, Pages: pages, Total: total, Query: q.Encode()}
	if pageN > 1 {
		q.Set("page", strconv.Itoa(pageN-1))
		p.PrevURL = path + "?" + q.Encode()
	}
	if pageN < pages {
		q.Set("page", strconv.Itoa(pageN+1))
		p.NextURL = path + "?" + q.Encode()
	}
	return p
}

// renderPageBlock renders one named block defined within a page template
// (used for htmx fragment refreshes that live inside a page file).
func (u *ui) renderPageBlock(w http.ResponseWriter, pageName, block string, p page) {
	t, ok := u.pages[pageName]
	if !ok {
		http.Error(w, "unknown page "+pageName, http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := t.ExecuteTemplate(w, block, p); err != nil {
		u.Logger.Warn("render failed", "page", pageName, "block", block, "error", err)
	}
}
