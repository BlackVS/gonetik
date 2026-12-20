package routeros

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/BlackVS/gonetik/internal/driver"
)

const certificateMaxBytes = 2 << 20
const certificateMaxRecords = 512
const certificateBegin = "gonetik-certificates-v1-begin"
const certificateEnd = "gonetik-certificates-v1-end"

// Fixed projection deliberately excludes pem, challenge-password and free-form
// auxiliary properties. No user input is interpolated into this read command.
// RouterOS includes .id automatically and rejects it as a requested value-name.
const certificateCommand = `:put "` + certificateBegin + `"; :put [:serialize value=[/certificate/print as-value proplist=name,fingerprint,private-key,smart-card-key,authority,trusted,trust-store] to=json options=json.no-string-conversion]; :put "` + certificateEnd + `"`

var _ driver.CertificateInspector = (*session)(nil)

// Certificates uses a dedicated channel on the existing pinned SSH transport.
// Unlike Runner.Run, this bounds output while receiving it and never logs raw
// RouterOS diagnostics. Availability/encoding on real versions needs lab evidence.
func (s *session) Certificates(ctx context.Context) ([]driver.Certificate, error) {
	raw, err := s.certificateOutput(ctx, certificateCommand)
	items, parseErr := parseCertificates(raw)
	if err != nil {
		// RouterOS may set a failing SSH exit status for a readable diagnostic.
		// Classify that static outcome, but never accept a list after exec failure.
		if errors.Is(parseErr, driver.ErrCertificateUnsupported) || errors.Is(parseErr, driver.ErrCertificateInaccessible) {
			return nil, parseErr
		}
		return nil, driver.ErrCertificateUnknown
	}
	return items, parseErr
}

type certificateBuffer struct {
	mu       sync.Mutex
	b        bytes.Buffer
	exceeded bool
	cancel   context.CancelFunc
}

func (b *certificateBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(p) > certificateMaxBytes-b.b.Len() {
		b.exceeded = true
		b.cancel()
		return 0, io.ErrShortWrite
	}
	return b.b.Write(p)
}

func (b *certificateBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.String()
}

var certificateID = regexp.MustCompile(`^\*[0-9a-fA-F]+$`)
var certificateFingerprint = regexp.MustCompile(`^[0-9a-fA-F]{40,128}$`)

func parseCertificates(out string) ([]driver.Certificate, error) {
	bad := driver.ErrCertificateUnknown
	if len(out) > certificateMaxBytes || !utf8.ValidString(out) {
		return nil, bad
	}
	// Only standalone diagnostic lines count, never words inside JSON strings.
	for _, line := range strings.Split(out, "\n") {
		line = strings.ToLower(strings.TrimSpace(line))
		if strings.HasPrefix(line, "not enough permissions") || strings.HasPrefix(line, "failure: not enough permissions") {
			return nil, driver.ErrCertificateInaccessible
		}
		if strings.HasPrefix(line, "bad command name certificate") || strings.HasPrefix(line, "bad command name serialize") {
			return nil, driver.ErrCertificateUnsupported
		}
	}
	out = strings.ReplaceAll(strings.TrimSpace(out), "\r\n", "\n")
	prefix, suffix := certificateBegin+"\n", "\n"+certificateEnd
	if !strings.HasPrefix(out, prefix) || !strings.HasSuffix(out, suffix) {
		return nil, bad
	}
	d := json.NewDecoder(strings.NewReader(strings.TrimSuffix(strings.TrimPrefix(out, prefix), suffix)))
	if t, err := d.Token(); err != nil || t != json.Delim('[') {
		return nil, bad
	}
	certs := make([]driver.Certificate, 0)
	ids, names, fingerprints := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for d.More() {
		if len(certs) == certificateMaxRecords {
			return nil, bad
		}
		fields, err := certificateObject(d)
		if err != nil {
			return nil, bad
		}
		var c driver.Certificate
		if json.Unmarshal(fields[".id"], &c.ID) != nil || !certificateID.MatchString(c.ID) {
			return nil, bad
		}
		if json.Unmarshal(fields["name"], &c.Name) != nil || c.Name == "" || len(c.Name) > 4096 {
			return nil, bad
		}
		if v, ok := fields["fingerprint"]; ok {
			if json.Unmarshal(v, &c.Fingerprint) != nil {
				return nil, bad
			}
			if c.Fingerprint != "" && (!certificateFingerprint.MatchString(c.Fingerprint) || len(c.Fingerprint)%2 != 0) {
				return nil, bad
			}
			c.Fingerprint = strings.ToLower(c.Fingerprint)
		}
		for key, dest := range map[string]**bool{"private-key": &c.PrivateKey, "smart-card-key": &c.SmartCardKey, "authority": &c.Authority, "trusted": &c.Trusted} {
			if v, ok := fields[key]; ok {
				if json.Unmarshal(v, dest) != nil {
					return nil, bad
				}
			}
		}
		if v, ok := fields["trust-store"]; ok && string(v) != "null" {
			var text string
			if json.Unmarshal(v, &text) == nil {
				c.TrustStore = []string{}
				if text != "" {
					c.TrustStore = strings.Split(text, ",")
				}
			} else if json.Unmarshal(v, &c.TrustStore) != nil {
				return nil, bad
			}
			if len(c.TrustStore) > 128 {
				return nil, bad
			}
			seen := map[string]bool{}
			for _, entry := range c.TrustStore {
				if entry == "" || len(entry) > 256 || seen[entry] {
					return nil, bad
				}
				seen[entry] = true
			}
		}
		if ids[c.ID] || names[c.Name] || (c.Fingerprint != "" && fingerprints[c.Fingerprint]) {
			return nil, bad
		}
		ids[c.ID], names[c.Name] = true, true
		if c.Fingerprint != "" {
			fingerprints[c.Fingerprint] = true
		}
		certs = append(certs, c)
	}
	if _, err := d.Token(); err != nil {
		return nil, bad
	}
	var extra any
	if !errors.Is(d.Decode(&extra), io.EOF) {
		return nil, bad
	}
	return certs, nil
}

func certificateObject(d *json.Decoder) (map[string]json.RawMessage, error) {
	if t, err := d.Token(); err != nil || t != json.Delim('{') {
		return nil, driver.ErrCertificateUnknown
	}
	fields := map[string]json.RawMessage{}
	for d.More() {
		t, err := d.Token()
		if err != nil {
			return nil, driver.ErrCertificateUnknown
		}
		key, ok := t.(string)
		if !ok {
			return nil, driver.ErrCertificateUnknown
		}
		switch key {
		case ".id", "name", "fingerprint", "private-key", "smart-card-key", "authority", "trusted", "trust-store":
		default:
			return nil, driver.ErrCertificateUnknown
		}
		if _, duplicate := fields[key]; duplicate {
			return nil, driver.ErrCertificateUnknown
		}
		var v json.RawMessage
		if d.Decode(&v) != nil || len(v) > 8192 {
			return nil, driver.ErrCertificateUnknown
		}
		fields[key] = v
	}
	_, err := d.Token()
	return fields, err
}

// Keep certificate reads bounded even on an interrupted SSH channel.
func (s *session) certificateOutput(ctx context.Context, command string) (string, error) {
	if s.client == nil {
		return "", driver.ErrCertificateUnknown
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	conn, err := s.client.DialSSH(ctx)
	if err != nil {
		return "", driver.ErrCertificateUnknown
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	ch, err := conn.NewSession()
	if err != nil {
		return "", driver.ErrCertificateUnknown
	}
	defer ch.Close()
	out := &certificateBuffer{cancel: cancel}
	ch.Stdout, ch.Stderr = out, out
	done := make(chan error, 1)
	go func() { done <- ch.Run(command) }()
	select {
	case err = <-done:
	case <-ctx.Done():
		conn.Close()
		<-done
		return "", driver.ErrCertificateUnknown
	}
	if out.exceeded {
		return "", driver.ErrCertificateUnknown
	}
	return out.String(), err
}
