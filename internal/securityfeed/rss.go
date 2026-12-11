package securityfeed

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"
)

const (
	MaxRSSBytes  = 4 << 20
	MaxRSSItems  = 2000
	maxTextBytes = 256 << 10
)

var cveID = regexp.MustCompile(`\bCVE-[0-9]{4}-[0-9]{4,}\b`)

type rssDocument struct {
	XMLName  xml.Name `xml:"rss"`
	Channels []struct {
		Items []struct {
			Title       string `xml:"title"`
			Link        string `xml:"link"`
			GUID        string `xml:"guid"`
			Date        string `xml:"pubDate"`
			Description string `xml:"description"`
			Content     string `xml:"http://purl.org/rss/1.0/modules/content/ encoded"`
		} `xml:"item"`
	} `xml:"channel"`
}

// ParseRSS accepts an entire bounded RSS document or rejects it. Returning a
// partial document could otherwise erase findings when a publisher truncates
// its response. URL validation controls rendered links, not network fetching.
func ParseRSS(r io.Reader, source string, fetchedAt time.Time) (Snapshot, error) {
	fail := func(err error) (Snapshot, error) { return Snapshot{}, err }
	if strings.TrimSpace(source) == "" || len(source) > 128 || fetchedAt.IsZero() {
		return fail(errors.New("source and retrieval time are required"))
	}
	body, err := io.ReadAll(io.LimitReader(r, MaxRSSBytes+1))
	if err != nil {
		return fail(fmt.Errorf("read RSS: %w", err))
	}
	if len(body) > MaxRSSBytes {
		return fail(errors.New("RSS exceeds size limit"))
	}
	d := xml.NewDecoder(bytes.NewReader(body))
	var doc rssDocument
	if err := d.Decode(&doc); err != nil {
		return fail(fmt.Errorf("decode RSS: %w", err))
	}
	// Decode alone accepts a second document after the closing element.
	for {
		t, err := d.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return fail(fmt.Errorf("RSS trailing content: %w", err))
		}
		switch t := t.(type) {
		case xml.CharData:
			if strings.TrimSpace(string(t)) != "" {
				return fail(errors.New("RSS has trailing content"))
			}
		case xml.Comment:
		default:
			return fail(errors.New("RSS has trailing content"))
		}
	}
	if len(doc.Channels) != 1 {
		return fail(errors.New("RSS must contain exactly one channel"))
	}
	items := doc.Channels[0].Items
	if len(items) > MaxRSSItems {
		return fail(errors.New("RSS exceeds item limit"))
	}
	out := Snapshot{ParserVersion: ParserVersion(source), Format: 1, Source: source, FetchedAt: fetchedAt.UTC(), Records: make([]Record, 0, len(items))}
	seen := map[string]bool{}
	for _, item := range items {
		if item.Content != "" {
			item.Description = item.Content
		}
		id := strings.TrimSpace(item.GUID)
		link := strings.TrimSpace(item.Link)
		if id == "" {
			id = link
		}
		if id == "" || len(id) > 4096 || seen[id] {
			return fail(errors.New("RSS contains missing, oversized or duplicate item identity"))
		}
		seen[id] = true
		title := strings.TrimSpace(item.Title)
		if title == "" || len(title) > 4096 || len(item.Description) > maxTextBytes {
			return fail(errors.New("RSS contains missing title or oversized text"))
		}
		u, err := url.Parse(link)
		if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || len(link) > 4096 {
			return fail(errors.New("RSS item requires an HTTPS reference without credentials"))
		}
		var published time.Time
		if strings.TrimSpace(item.Date) != "" {
			for _, layout := range []string{time.RFC1123Z, time.RFC1123, time.RFC822Z, time.RFC822} {
				published, err = time.Parse(layout, strings.TrimSpace(item.Date))
				if err == nil {
					break
				}
			}
			if err != nil {
				return fail(errors.New("RSS contains unsupported publication date"))
			}
		}
		aliases := map[string]bool{}
		for _, alias := range cveID.FindAllString(strings.ToUpper(title+"\n"+item.Description), -1) {
			aliases[alias] = true
		}
		rec := Record{Source: source, ID: id, Title: title, URL: link, Description: item.Description, Published: published.UTC()}
		if source == "mikrotik-security" {
			rec.FixedReleases = vendorFixedReleases(item.Description)
		}
		for alias := range aliases {
			rec.CVEReferences = append(rec.CVEReferences, alias)
		}
		sort.Strings(rec.CVEReferences)
		out.Records = append(out.Records, rec)
	}
	return out, nil
}
