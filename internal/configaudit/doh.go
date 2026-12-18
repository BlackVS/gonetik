package configaudit

import (
	"strings"

	"github.com/BlackVS/gonetik/internal/snapshot"
)

// Keep uncertain and disabled outcomes separately acknowledgeable. Neither
// the endpoint (which can contain a token) nor the forwarder name is reported.
func checkDoHDisabled(c *Config) []Finding {
	return dohFindings(c, dohOff, "DoH certificate verification is disabled. DNS answers could come from an impersonated server.",
		"Check the router clock, DNS bootstrap and trusted CA for DNS before enabling verify-doh-cert. Test resolution after the change.")
}

func checkDoHUnknown(c *Config) []Finding {
	return dohFindings(c, dohUnknown, "The export does not establish whether DoH certificate verification is enabled.",
		"Inspect verify-doh-cert on the router in this section and check enabled forwarders individually. Collect a fresh configuration after changes.")
}

type dohState int

const (
	dohSkip dohState = iota
	dohOff
	dohUnknown
)

func dohFindings(c *Config, want dohState, message, fix string) []Finding {
	var out []Finding
	for _, path := range []string{"/ip dns", "/ip dns forwarders"} {
		body, ok := c.Section(path)
		if !ok {
			continue
		}
		// Reuse the export tokenizer so quoted comments cannot supply flags.
		export := snapshot.Canonicalizer{}.Canonicalize(path + "\n" + body)
		for _, entry := range export.Sections[0].Entries {
			if dohVerification(entry, path == "/ip dns forwarders", c.OSVersion) == want {
				out = append(out, Finding{Section: path, Message: message, Fix: fix})
				break
			}
		}
	}
	return out
}

func dohVerification(entry snapshot.Entry, forwarder bool, version string) dohState {
	endpoint := "use-doh-server"
	if forwarder {
		endpoint = "doh-servers"
	}
	configured := false
	var disabled, verify string
	for _, prop := range entry.Props {
		value := prop.Value
		if len(value) >= 2 && value[0] == '"' && value[len(value)-1] == '"' {
			value = value[1 : len(value)-1]
		}
		switch prop.Key {
		case endpoint:
			configured = configured || value != ""
		case "disabled":
			disabled = dohFlag(disabled, value)
		case "verify-doh-cert":
			verify = dohFlag(verify, value)
		}
	}
	if !configured || forwarder && disabled == "yes" {
		return dohSkip
	}
	if forwarder && disabled != "" && disabled != "no" {
		return dohUnknown
	}
	switch verify {
	case "yes":
		return dohSkip
	case "no":
		return dohOff
	case "":
		// Qualified compact export on 7.24.2 and RouterOS 7.26 DNS manual.
		// Global verification defaults off, forwarder verification defaults on.
		switch strings.TrimSuffix(strings.TrimSpace(version), " (stable)") {
		case "7.24.2", "7.26", "7.26.0":
			if forwarder {
				return dohSkip
			}
			return dohOff
		}
	}
	return dohUnknown
}

// Only absence can use a version default. Conflicting or empty flags cannot.
func dohFlag(prior, value string) string {
	if prior != "" || (value != "yes" && value != "no") {
		return "unknown"
	}
	return value
}
