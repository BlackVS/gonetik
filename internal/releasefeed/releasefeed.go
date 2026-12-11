// Package releasefeed reads release announcements without contacting routers.
package releasefeed

import (
	"context"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"time"

	"github.com/BlackVS/gonetik/internal/rosver"
)

const maxFeedBytes = 2 << 20

var titlePattern = regexp.MustCompile(`^RouterOS ([0-9]+\.[0-9]+(?:\.[0-9]+)?(?:(?:beta|rc)[0-9]+)?) \[(stable|long-term|testing|development)\]$`)

// Release is an announcement, not proof that a router can install this build.
type Release struct {
	Version     string
	Channel     string
	PublishedAt time.Time
	FetchedAt   time.Time
}

func endpoint(channel string) (string, error) {
	switch channel {
	case "stable", "long-term", "testing", "development":
		return "https://cdn.mikrotik.com/routeros/latest-" + channel + ".rss", nil
	default:
		return "", fmt.Errorf("unsupported release channel %q", channel)
	}
}

// Latest retrieves the official channel announcement. URLs in its contents are
// never followed; redirects cannot move the request to another origin.
func Latest(ctx context.Context, channel string, client *http.Client) (Release, error) {
	u, err := endpoint(channel)
	if err != nil {
		return Release{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	var c http.Client
	if client != nil {
		c = *client
	}
	c.CheckRedirect = func(r *http.Request, via []*http.Request) error {
		if len(via) > 3 || r.URL.Scheme != "https" || r.URL.Host != "cdn.mikrotik.com" {
			return fmt.Errorf("release feed redirect refused")
		}
		return nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return Release{}, err
	}
	req.Header.Set("User-Agent", "Gonetik-Releases/1")
	req.Header.Set("Accept", "application/rss+xml")
	resp, err := c.Do(req)
	if err != nil {
		return Release{}, fmt.Errorf("release feed unavailable: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return Release{}, fmt.Errorf("release feed returned HTTP %d", resp.StatusCode)
	}
	return Parse(resp.Body, channel, time.Now().UTC())
}

// Parse rejects ambiguous feeds instead of choosing the largest version number:
// a channel's announcement may legitimately be lower than an installed version.
func Parse(r io.Reader, channel string, fetched time.Time) (Release, error) {
	if _, err := endpoint(channel); err != nil {
		return Release{}, err
	}
	b, err := io.ReadAll(io.LimitReader(r, maxFeedBytes+1))
	if err != nil {
		return Release{}, err
	}
	if len(b) > maxFeedBytes {
		return Release{}, fmt.Errorf("release feed exceeds size limit")
	}
	var feed struct {
		XMLName xml.Name `xml:"rss"`
		Items   []struct {
			Title string `xml:"title"`
			Date  string `xml:"pubDate"`
		} `xml:"channel>item"`
	}
	if err := xml.Unmarshal(b, &feed); err != nil {
		return Release{}, fmt.Errorf("invalid release feed: %w", err)
	}
	if len(feed.Items) != 1 {
		return Release{}, fmt.Errorf("release feed must contain one unambiguous channel announcement")
	}
	i := feed.Items[0]
	m := titlePattern.FindStringSubmatch(i.Title)
	if len(m) != 3 || m[2] != channel {
		return Release{}, fmt.Errorf("release announcement does not match requested channel")
	}
	if _, err := rosver.Parse(m[1]); err != nil {
		return Release{}, err
	}
	published, err := time.Parse(time.RFC1123Z, i.Date)
	if err != nil {
		return Release{}, fmt.Errorf("invalid release publication date")
	}
	return Release{Version: m[1], Channel: channel, PublishedAt: published.UTC(), FetchedAt: fetched}, nil
}
