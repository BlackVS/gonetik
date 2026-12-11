package securityfeed

import (
	"strings"
	"testing"
	"time"
)

const testItem = `<item><title>Security notice</title><guid>vendor:notice</guid><link>https://example.org/notice</link><pubDate>Thu, 26 Nov 2026 12:00:00 +0000</pubDate><description><![CDATA[<p>Investigating an issue.</p>]]></description></item>`

func TestRSSContentModule(t *testing.T) {
	xml := `<rss xmlns:content="http://purl.org/rss/1.0/modules/content/"><channel><item><title>Release</title><guid>release</guid><link>https://example.org/release</link><description></description><content:encoded><![CDATA[Fix CVE-2026-10001 <script>untrusted()</script>]]></content:encoded></item></channel></rss>`
	s, err := ParseRSS(strings.NewReader(xml), "mikrotik-changelog", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Records) != 1 || len(s.Records[0].CVEReferences) != 1 || !strings.Contains(s.Records[0].Description, "<script>") {
		t.Fatalf("content module lost: %+v", s)
	}
	if s.Records[0].ApplicabilityComplete {
		t.Fatal("release prose became affected-version evidence")
	}
}

func document(items string) string {
	return `<rss version="2.0"><channel>` + items + `</channel></rss>`
}

func TestRSSAnnouncementBeforeCVE(t *testing.T) {
	now := time.Date(2026, 11, 26, 15, 0, 0, 0, time.UTC)
	first, err := ParseRSS(strings.NewReader(document(testItem)), "vendor-security", now)
	if err != nil {
		t.Fatal(err)
	}
	if len(first.Records) != 1 || len(first.Records[0].CVEReferences) != 0 {
		t.Fatalf("unexpected record: %+v", first)
	}
	// Fictional identifiers are test data only. A later CVE assignment must
	// preserve the announcement identity used by history and notifications.
	updated := strings.Replace(testItem, "Investigating an issue.", "CVE-2099-12345; CVE-2099-12345", 1)
	second, err := ParseRSS(strings.NewReader(document(updated)), "vendor-security", now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	a, b := first.Records[0], second.Records[0]
	if a.ID != b.ID || len(b.CVEReferences) != 1 || b.CVEReferences[0] != "CVE-2099-12345" {
		t.Fatalf("identity or aliases lost: %+v", b)
	}
	if !a.Published.Equal(b.Published) || first.FetchedAt.Equal(second.FetchedAt) {
		t.Fatal("retrieval and publication times confused")
	}
	if !strings.Contains(a.Description, "<p>") {
		t.Fatal("publisher text unexpectedly rewritten")
	}
}

func TestRSSRejectsWholeInvalidResponse(t *testing.T) {
	cases := map[string]string{
		"truncated":         `<rss><channel>` + testItem,
		"second document":   document(testItem) + document(testItem),
		"duplicate":         document(testItem + testItem),
		"script link":       document(strings.Replace(testItem, "https://example.org/notice", "javascript:alert(1)", 1)),
		"credentials":       document(strings.Replace(testItem, "https://example.org/notice", "https://user:secret@example.org/notice", 1)),
		"bad date":          document(strings.Replace(testItem, "Thu, 26 Nov 2026 12:00:00 +0000", "yesterday", 1)),
		"oversized":         strings.Repeat(" ", MaxRSSBytes+1),
		"multiple channels": `<rss><channel></channel><channel></channel></rss>`,
		"wrong format":      `<html><body>upstream error</body></html>`,
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			got, err := ParseRSS(strings.NewReader(body), "vendor-security", time.Now())
			if err == nil || got.Format != 0 || len(got.Records) != 0 {
				t.Fatalf("partial/invalid snapshot accepted: %+v, %v", got, err)
			}
		})
	}
}
