// Package selfupdate implements verification and maintenance for Gonetik itself.
// It does not manage RouterOS updates.
package selfupdate

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"strings"
	"time"
)

const maxArtifactBytes int64 = 256 << 20

// Source locations never supply trust anchors. All release files come from
// one HTTPS directory; credentials never follow redirects.
type Source struct {
	Version       string `json:"version,omitempty"`
	ReleaseURL    string `json:"release_url"`
	Token         string `json:"-"`
	Edition       string `json:"edition,omitempty"`
	EditionAssets bool   `json:"-"`
	GitHub        bool   `json:"-"`
}

func sourceURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.RawPath != "" {
		return nil, errors.New("update source must be an HTTPS URL without credentials, query or fragment")
	}
	if path.Clean(u.Path) != strings.TrimSuffix(u.Path, "/") && u.Path != "" && u.Path != "/" {
		return nil, errors.New("update source path must not contain traversal or repeated separators")
	}
	u.Path = strings.TrimSuffix(u.Path, "/") + "/"
	return u, nil
}

func (s Source) validate() (*url.URL, error) {
	if strings.ContainsAny(s.Token, "\r\n") {
		return nil, errors.New("invalid repository credential")
	}
	return sourceURL(s.ReleaseURL)
}

// boundedFetcher shares bounded input handling between HTTPS and local bundles.
// os.Root keeps offline paths within the supplied directory.
type boundedFetcher struct {
	ctx    context.Context
	source Source
	base   *url.URL
	client *http.Client
	bundle *os.Root
}

func (f *boundedFetcher) read(name string, limit int64) ([]byte, error) {
	if err := f.ctx.Err(); err != nil {
		return nil, err
	}
	if limit < 0 || limit > maxArtifactBytes {
		return nil, errors.New("update download exceeds permitted size")
	}
	if !validAssetName(name) {
		return nil, errors.New("invalid update resource name")
	}
	remoteName := name
	if f.source.EditionAssets {
		switch f.source.Edition {
		case "community", "home", "pro":
		default:
			return nil, errors.New("invalid release asset edition")
		}
		remoteName = "gonetik-" + f.source.Edition + "-" + strings.TrimPrefix(name, "gonetik-")
	}
	raw := f.base.String() + remoteName
	var reader io.ReadCloser
	if f.bundle != nil {
		file, openErr := f.bundle.Open(name)
		if errors.Is(openErr, os.ErrNotExist) {
			return nil, fmt.Errorf("offline update file %s is missing", name)
		}
		if openErr != nil {
			return nil, errors.New("cannot read offline update resource")
		}
		info, statErr := file.Stat()
		if statErr != nil || !info.Mode().IsRegular() {
			file.Close()
			return nil, errors.New("offline update resource must be a regular file")
		}
		reader = file
	} else {
		req, reqErr := http.NewRequestWithContext(f.ctx, http.MethodGet, raw, nil)
		if reqErr != nil {
			return nil, errors.New("cannot construct update request")
		}
		if f.source.Token != "" {
			req.Header.Set("Authorization", "Bearer "+f.source.Token)
		}
		client := *f.client
		if f.source.GitHub {
			if f.source.Token != "" || f.base.Host != "github.com" {
				return nil, errors.New("invalid public GitHub asset source")
			}
			client.CheckRedirect = githubAssetRedirect
		}
		resp, requestErr := client.Do(req)
		if requestErr != nil {
			if f.ctx.Err() != nil {
				return nil, f.ctx.Err()
			}
			return nil, errors.New("update request failed; check connectivity, TLS and source configuration")
		}
		if resp.StatusCode != http.StatusOK {
			resp.Body.Close()
			return nil, fmt.Errorf("update download returned HTTP %d for %s", resp.StatusCode, name)
		}
		if resp.ContentLength > limit {
			resp.Body.Close()
			return nil, errors.New("update response exceeds signed or metadata size limit")
		}
		reader = resp.Body
	}
	defer reader.Close()
	data, err := io.ReadAll(io.LimitReader(reader, limit+1))
	if err != nil {
		return nil, errors.New("could not read complete update resource")
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("update resource exceeds %d-byte limit", limit)
	}
	if err := f.ctx.Err(); err != nil {
		return nil, err
	}
	return data, nil
}

func updateClient() *http.Client {
	return &http.Client{Timeout: time.Minute, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

// GitHub public assets redirect to its download host. No credentials follow.
func githubAssetRedirect(req *http.Request, via []*http.Request) error {
	if len(via) > 3 || req.URL.Scheme != "https" || req.URL.User != nil || req.URL.Port() != "" ||
		(req.URL.Host != "release-assets.githubusercontent.com" && req.URL.Host != "github.com") {
		return errors.New("untrusted GitHub asset redirect")
	}
	req.Header.Del("Authorization")
	req.Header.Del("Cookie")
	return nil
}
