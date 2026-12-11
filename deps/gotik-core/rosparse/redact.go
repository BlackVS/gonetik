package rosparse

import "strings"

// Redacted replaces sensitive property values in structured outputs when
// redaction is enabled.
const Redacted = "***REDACTED***"

// sensitiveSuffixes are property names (and "-"-suffixes) whose values are
// secrets. Suffix matching covers the families: "wpa-pre-shared-key",
// "wpa2-pre-shared-key", "radius ... secret", "authentication-password", …
// "public-key" stays visible: only "private-key" is secret material.
//
// gotik redacts these regardless of whether a given RouterOS version happens
// to hide them from `print as-value` — versions differ, and `print detail` /
// `get value-name` / `/export show-sensitive` can each expose them. Never
// rely on the router hiding a secret; redact by name here.
var sensitiveSuffixes = []string{
	"password",
	"passphrase",
	"secret",
	"private-key",
	"pre-shared-key",    // wireless WPA
	"preshared-key",     // WireGuard peer (one word — distinct from the above)
	"auth-key",          // OSPF/BGP/routing MD5 authentication keys
	"community",         // SNMP
	"http-header-field", // fetch headers can carry bearer tokens, cookies or API keys
}

// IsSensitiveKey reports whether a RouterOS property name holds secret
// material. The list is maintained here only and covered by golden tests
// per scope.
func IsSensitiveKey(key string) bool {
	k := strings.ToLower(key)
	for _, s := range sensitiveSuffixes {
		if k == s || strings.HasSuffix(k, "-"+s) {
			return true
		}
	}
	return false
}

// RedactProps replaces sensitive values in place and returns the map.
// Empty values stay empty: redacting nothing would fake the presence of a
// secret (e.g. "password=" on a keys-only user).
func RedactProps(props map[string]string) map[string]string {
	for k, v := range props {
		if v != "" && IsSensitiveKey(k) {
			props[k] = Redacted
		}
	}
	return props
}

// RedactRecords applies RedactProps to every record and returns the slice.
func RedactRecords(recs []Record) []Record {
	for i := range recs {
		RedactProps(recs[i].Props)
	}
	return recs
}
