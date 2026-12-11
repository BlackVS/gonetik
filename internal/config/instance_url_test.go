package config

import "testing"

func TestNormalizeInstanceURL(t *testing.T) {
	for input, want := range map[string]string{"": "", " https://Gonetik.Example.COM:443/ ": "https://gonetik.example.com", "https://localhost:9443": "https://localhost:9443", "https://[2001:db8::1]:9443": "https://[2001:db8::1]:9443"} {
		got, err := NormalizeInstanceURL(input)
		if err != nil || got != want {
			t.Fatalf("%q: %q %v", input, got, err)
		}
	}
	for _, input := range []string{"http://example.com", "https://user:pass@example.com", "https://example.com/path", "https://example.com?x=1", "https://example.com?", "https://example.com#x", "https://example.com:0", "https://example.com:65536", "https://example.com:", "https://bad_host", "https://-bad.example", "https://a..b", "https://[fe80::1%25eth0]", "javascript:alert(1)"} {
		if got, err := NormalizeInstanceURL(input); err == nil {
			t.Fatalf("accepted %q as %q", input, got)
		}
	}
}
