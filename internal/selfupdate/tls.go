package selfupdate

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"
)

// TLSPreview carries public information only. The terminal owns the private
// material, the lifetime of the socket and the actual replacement.
const TLSSocket = "/run/gonetik-tls-confirm.sock"

type TLSPreview struct {
	ID, URL, Current string
	Challenge        string
	Renew            bool
	DER              []byte
	Until            time.Time
}

type TLSInfo struct {
	Mode, Names, Expiry, SHA256 string
}

func (p TLSPreview) Info() TLSInfo {
	leaf, err := x509.ParseCertificate(p.DER)
	if err != nil {
		return TLSInfo{}
	}
	mode := "Supplied"
	if leaf.CheckSignature(leaf.SignatureAlgorithm, leaf.RawTBSCertificate, leaf.Signature) == nil {
		mode = "Self-signed"
	}
	if p.Challenge == "http-01" || p.Challenge == "dns-01" {
		mode = "Let\x27s Encrypt (" + p.Challenge + ")"
	}
	names := append([]string(nil), leaf.DNSNames...)
	for _, ip := range leaf.IPAddresses {
		names = append(names, ip.String())
	}
	return TLSInfo{mode, strings.Join(names, ", "), leaf.NotAfter.UTC().Format(time.RFC3339), fmt.Sprintf("%x", sha256.Sum256(leaf.Raw))}
}

func (p TLSPreview) PEM() []byte {
	leaf, err := x509.ParseCertificate(p.DER)
	if err != nil {
		return nil
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw})
}

func LocalTLS(ctx context.Context, id string) (TLSPreview, error) {
	var p TLSPreview
	d := net.Dialer{Timeout: time.Second}
	c, err := d.DialContext(ctx, "unix", TLSSocket)
	if err != nil {
		return p, err
	}
	defer c.Close()
	if err = c.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		return p, err
	}
	if err = json.NewEncoder(c).Encode(id); err != nil {
		return p, err
	}
	if err = json.NewDecoder(io.LimitReader(c, 2<<20)).Decode(&p); err != nil {
		return p, err
	}
	if p.ID == "" || id != "" && id != p.ID || p.Info().SHA256 == "" {
		return TLSPreview{}, errors.New("invalid certificate preview")
	}
	return p, nil
}
