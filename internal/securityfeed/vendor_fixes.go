package securityfeed

import (
	"html"
	"regexp"
	"strings"

	"github.com/BlackVS/gonetik/internal/rosver"
)

type FixedRelease struct {
	Version string `json:"version"`
	Channel string `json:"channel"`
}

// Narrow vendor publication patterns extract explicit fix lists only, not
// affected ranges or prerequisites. Unknown wording stays in the source text.
var vendorFixList = regexp.MustCompile(`(?is)<p>\s*(?:<strong>\s*)?(?:Fix status:|This issue is fixed in:)(?:\s*</strong>)?\s*</p>\s*<ul>(.*?)</ul>`)
var vendorFixItem = regexp.MustCompile(`(?is)<li>\s*([^<]+)\s*</li>`)
var versionChannelFix = regexp.MustCompile(`^([0-9]+\.[0-9]+(?:\.[0-9]+)?(?:(?:beta|rc)[0-9]+)?) \((stable|long-term|testing|development)\)$`)
var channelVersionFix = regexp.MustCompile(`^v[0-9]+ (stable|long-term|testing|development) - fixed, since ([0-9]+\.[0-9]+(?:\.[0-9]+)?(?:(?:beta|rc)[0-9]+)?)$`)

func vendorFixedReleases(body string) []FixedRelease {
	var out []FixedRelease
	seen := map[string]bool{}
	for _, list := range vendorFixList.FindAllStringSubmatch(body, -1) {
		for _, item := range vendorFixItem.FindAllStringSubmatch(list[1], -1) {
			text := strings.TrimSpace(html.UnescapeString(item[1]))
			var fix FixedRelease
			if m := versionChannelFix.FindStringSubmatch(text); m != nil {
				fix = FixedRelease{m[1], m[2]}
			} else if m := channelVersionFix.FindStringSubmatch(text); m != nil {
				fix = FixedRelease{m[2], m[1]}
			} else {
				continue
			}
			if _, ok := compareVersion(fix.Version, fix.Version); !ok || seen[fix.Version+":"+fix.Channel] {
				continue
			}
			seen[fix.Version+":"+fix.Channel] = true
			out = append(out, fix)
		}
	}
	return out
}

func SameTrainFixes(rec Record, version string) []FixedRelease {
	if _, ok := compareVersion(version, version); !ok {
		return nil
	}
	dev, err := rosver.Parse(version)
	if err != nil {
		return nil
	}
	var out []FixedRelease
	for _, fix := range rec.FixedReleases {
		v, err := rosver.Parse(fix.Version)
		if err == nil && v.Train() == dev.Train() {
			out = append(out, fix)
		}
	}
	return out
}
