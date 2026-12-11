package securityfeed

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"time"
)

const (
	MikroTikSecurityURL  = "https://cdn.mikrotik.com/web-assets/supportsec/rss.xml"
	MikroTikChangelogURL = "https://cdn.mikrotik.com/routeros/latest-stable-and-long-term.rss"
	NVDURL               = "https://services.nvd.nist.gov/rest/json/cves/2.0"
	KEVURL               = "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json"
)

// Client fetches only fixed public source endpoints. Reference links in the
// downloaded records never become requests. A future custom-feed connector
// must independently validate its network boundary.
type Client struct{ HTTP *http.Client }

type sourceHTTPError int

func (e sourceHTTPError) Error() string { return fmt.Sprintf("source returned HTTP %d", int(e)) }

func (c Client) get(ctx context.Context, endpoint string, consume func(io.Reader) error) error {
	base := c.HTTP
	if base == nil {
		base = &http.Client{Timeout: 45 * time.Second}
	}
	client := *base
	// A redirect cannot silently move a source request to an unrelated host.
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) > 3 || req.URL.Scheme != "https" || req.URL.Host != via[0].URL.Host {
			return errors.New("source redirect refused")
		}
		return nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "Gonetik-Security/1")
	req.Header.Set("Accept", "application/json, application/rss+xml, text/xml")
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("source request failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return sourceHTTPError(resp.StatusCode)
	}
	return consume(resp.Body)
}

func (c Client) SecurityRSS(ctx context.Context) (Snapshot, error) {
	return c.rss(ctx, MikroTikSecurityURL, "mikrotik-security")
}

func (c Client) ChangelogRSS(ctx context.Context) (Snapshot, error) {
	return c.rss(ctx, MikroTikChangelogURL, "mikrotik-changelog")
}

func (c Client) rss(ctx context.Context, endpoint, source string) (Snapshot, error) {
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	var out Snapshot
	err := c.get(ctx, endpoint, func(r io.Reader) error {
		var err error
		out, err = ParseRSS(r, source, time.Now())
		return err
	})
	if err != nil {
		return Snapshot{}, err
	}
	return out, nil
}

// NVD retrieves a bounded product search, not a query about private inventory.
// Keyword results remain candidates until Match evaluates structured evidence.
func (c Client) NVD(ctx context.Context) (Snapshot, error) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	out := Snapshot{ParserVersion: ParserVersion("nvd"), Format: 1, Source: "nvd", FetchedAt: time.Now().UTC()}
	total := -1
	seen := map[string]bool{}
	for start := 0; ; {
		q := url.Values{"keywordSearch": {"RouterOS"}, "resultsPerPage": {"1000"}, "startIndex": {strconv.Itoa(start)}}
		var page NVDPage
		err := c.get(ctx, NVDURL+"?"+q.Encode(), func(r io.Reader) error { var err error; page, err = ParseNVD(r, out.FetchedAt); return err })
		if err != nil {
			return Snapshot{}, err
		}
		if page.Start != start || total >= 0 && page.Total != total {
			return Snapshot{}, errors.New("NVD pagination changed during refresh; retry later")
		}
		total = page.Total
		for _, rec := range page.Records {
			if seen[rec.ID] {
				return Snapshot{}, errors.New("duplicate NVD record across pages")
			}
			seen[rec.ID] = true
			out.Records = append(out.Records, rec)
		}
		start += page.Count
		if start == total {
			return out, nil
		}
		if page.Count == 0 {
			return Snapshot{}, errors.New("NVD returned incomplete pagination")
		}
		// Pace sequential unauthenticated requests; no goroutine per device.
		t := time.NewTimer(6 * time.Second)
		select {
		case <-ctx.Done():
			t.Stop()
			return Snapshot{}, ctx.Err()
		case <-t.C:
		}
	}
}

func (c Client) KEV(ctx context.Context) (map[string]bool, error) {
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	var out map[string]bool
	err := c.get(ctx, KEVURL, func(r io.Reader) error { var err error; out, err = ParseKEV(r); return err })
	if err != nil {
		return nil, err
	}
	return out, nil
}
