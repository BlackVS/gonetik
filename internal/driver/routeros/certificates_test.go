package routeros

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/BlackVS/gonetik/internal/driver"
	"golang.org/x/crypto/ssh"
)

func certificateFrame(body string) string {
	return certificateBegin + "\n" + body + "\n" + certificateEnd + "\n"
}

func TestCertificateParser(t *testing.T) {
	name := "odd \"quote\" ; $value \\ name\n<private>"
	row := map[string]any{".id": "*A", "name": name, "fingerprint": strings.Repeat("AB", 32), "private-key": true, "authority": false, "trusted": true, "trust-store": []string{"www", "sstp"}}
	body, _ := json.Marshal([]any{row})
	items, err := parseCertificates(certificateFrame(string(body)))
	if err != nil || len(items) != 1 {
		t.Fatalf("inventory rejected: %v", err)
	}
	c := items[0]
	if c.Name != name || c.PrivateKey == nil || !*c.PrivateKey || c.Authority == nil || *c.Authority || c.SmartCardKey != nil || c.Fingerprint != strings.Repeat("ab", 32) || len(c.TrustStore) != 2 {
		t.Fatalf("metadata mismatch: %+v", c)
	}
	unknown, err := parseCertificates(certificateFrame(`[{".id":"*1","name":"template","trust-store":null}]`))
	if err != nil || unknown[0].PrivateKey != nil || unknown[0].Trusted != nil || unknown[0].TrustStore != nil || unknown[0].Fingerprint != "" {
		t.Fatal("missing metadata inferred")
	}
	empty, err := parseCertificates(certificateFrame(`[]`))
	if err != nil || empty == nil || len(empty) != 0 {
		t.Fatal("explicit empty list rejected")
	}
	for _, bad := range []string{
		"", `[]`, certificateFrame(`null`), certificateFrame(`{}`), certificateFrame(`[{".id":"*1","name":"a"}`),
		certificateFrame(`[{".id":"*1","name":"a","name":"b"}]`), certificateFrame(`[{".id":"*1","name":"a","pem":"PRIVATE-SENTINEL"}]`),
		certificateFrame(`[{".id":"*1","name":"a","private-key":"yes"}]`), certificateFrame(`[{".id":"*1","name":"a","fingerprint":"oops"}]`),
		certificateFrame(`[{".id":"*1","name":"a"},{".id":"*1","name":"b"}]`), certificateFrame(`[{".id":"*1","name":"a"},{".id":"*2","name":"a"}]`),
		certificateFrame(`[{".id":"*1","name":"a","trust-store":["www","www"]}]`), certificateFrame(`[] []`),
		certificateBegin + "\n[]", certificateFrame(`[{"name":"a"}]`), certificateFrame(`[{".id":"*1","name":""}]`),
		certificateFrame(`[]`) + "private-suffix", strings.Repeat("x", certificateMaxBytes+1), certificateFrame("[\xff]"),
	} {
		if got, err := parseCertificates(bad); !errors.Is(err, driver.ErrCertificateUnknown) || got != nil || strings.Contains(err.Error(), "SENTINEL") {
			t.Fatalf("bad input accepted or exposed: %v", err)
		}
	}
	for text, want := range map[string]error{"failure: not enough permissions (9) PRIVATE-SENTINEL": driver.ErrCertificateInaccessible, "bad command name serialize (line 1 column 2)": driver.ErrCertificateUnsupported} {
		if _, err := parseCertificates(text); !errors.Is(err, want) {
			t.Fatalf("diagnostic: %v", err)
		}
	}
	var rows []any
	for i := 0; i < certificateMaxRecords+1; i++ {
		rows = append(rows, map[string]string{".id": fmt.Sprintf("*%X", i+1), "name": strconv.Itoa(i)})
	}
	many, _ := json.Marshal(rows)
	if _, err := parseCertificates(certificateFrame(string(many))); err == nil {
		t.Fatal("record budget ignored")
	}
}

func TestCertificateReceiveBudget(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	b := &certificateBuffer{cancel: cancel}
	if n, err := b.Write(make([]byte, certificateMaxBytes)); err != nil || n != certificateMaxBytes {
		t.Fatal("exact budget rejected")
	}
	if _, err := b.Write([]byte("x")); err == nil || ctx.Err() == nil || len(b.String()) != certificateMaxBytes {
		t.Fatal("overflow buffered or did not cancel")
	}
}

// Real SSH streams exercise limits and cancellation before parsing. The fixture
// accepts only the production dial probe and metadata projection.
func certificateSSH(t *testing.T, output string, hang bool) driver.Target {
	t.Helper()
	return commandSSH(t, output, hang, nil)
}

func commandSSH(t *testing.T, output string, hang bool, reply func(string) string) driver.Target {
	t.Helper()
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	signer, _ := ssh.NewSignerFromKey(key)
	cfg := &ssh.ServerConfig{NoClientAuth: true}
	cfg.AddHostKey(signer)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var conns []net.Conn
	t.Cleanup(func() {
		ln.Close()
		mu.Lock()
		defer mu.Unlock()
		for _, c := range conns {
			c.Close()
		}
	})
	go func() {
		for {
			tcp, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns = append(conns, tcp)
			mu.Unlock()
			go func() {
				conn, chans, reqs, err := ssh.NewServerConn(tcp, cfg)
				if err != nil {
					return
				}
				defer conn.Close()
				go ssh.DiscardRequests(reqs)
				for incoming := range chans {
					ch, rs, err := incoming.Accept()
					if err != nil {
						return
					}
					go func() {
						defer ch.Close()
						for req := range rs {
							if req.Type != "exec" {
								req.Reply(false, nil)
								continue
							}
							var v struct{ Command string }
							ssh.Unmarshal(req.Payload, &v)
							req.Reply(true, nil)
							switch v.Command {
							case "/system/identity/print":
								io.WriteString(ch, "name: synthetic\n")
							case certificateCommand:
								// Observed on both lab versions: .id is always returned,
								// but is not a valid requested value-name.
								_, properties, _ := strings.Cut(v.Command, "proplist=")
								properties, _, _ = strings.Cut(properties, "]")
								for _, property := range strings.Split(properties, ",") {
									if property == ".id" {
										io.WriteString(ch, "input does not match any value of value-name\n")
										return
									}
								}
								if hang {
									io.Copy(io.Discard, ch)
									return
								}
								io.WriteString(ch, output)
							default:
								if reply != nil {
									io.WriteString(ch, reply(v.Command))
								} else {
									io.WriteString(ch, "failure: unexpected command\n")
								}
							}
							status := uint32(0)
							if strings.HasPrefix(output, "failure:") || strings.HasPrefix(output, "bad command") {
								status = 1
							}
							ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{status}))
							return
						}
					}()
				}
			}()
		}
	}()
	host, port, _ := net.SplitHostPort(ln.Addr().String())
	p, _ := strconv.Atoi(port)
	return driver.Target{Address: host, Port: p, Username: "synthetic", Password: "synthetic-fixture", HostKeyCallback: ssh.FixedHostKey(signer.PublicKey()), SSHTimeout: time.Second, CommandTimeout: time.Second}
}

func TestCertificateSSH(t *testing.T) {
	for _, tc := range []struct {
		name, out string
		hang      bool
		want      error
	}{
		{"empty", certificateFrame(`[]`), false, nil},
		{"metadata", certificateFrame(`[{".id":"*1","name":"synthetic","private-key":true}]`), false, nil},
		{"measured-shape", certificateFrame(`[{".id":"*1","name":"lab-ca","fingerprint":"1111111111111111111111111111111111111111111111111111111111111111","private-key":true,"authority":true,"trusted":false,"trust-store":"all"},{".id":"*2","name":"lab-leaf","fingerprint":"2222222222222222222222222222222222222222222222222222222222222222","private-key":true,"trusted":false,"trust-store":"sstp,www"}]`), false, nil},
		{"denied", "failure: not enough permissions (9) PRIVATE-SENTINEL", false, driver.ErrCertificateInaccessible},
		{"unsupported", "bad command name serialize", false, driver.ErrCertificateUnsupported},
		{"truncated", certificateBegin + "\n[]", false, driver.ErrCertificateUnknown},
		{"overflow", strings.Repeat("x", certificateMaxBytes+1), false, driver.ErrCertificateUnknown},
		{"cancel", "", true, driver.ErrCertificateUnknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			target := certificateSSH(t, tc.out, tc.hang)
			var logs strings.Builder
			d := &Driver{Logger: slog.New(slog.NewTextHandler(&logs, nil))}
			s, err := d.Dial(context.Background(), target)
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
			defer cancel()
			items, err := s.(driver.CertificateInspector).Certificates(ctx)
			if !errors.Is(err, tc.want) {
				t.Fatalf("got %v want %v", err, tc.want)
			}
			if tc.want != nil && items != nil {
				t.Fatal("partial list returned")
			}
			if tc.name == "measured-shape" && (len(items) != 2 || items[1].Authority != nil || items[1].SmartCardKey != nil || items[1].Trusted == nil || *items[1].Trusted || strings.Join(items[1].TrustStore, ",") != "sstp,www") {
				t.Fatal("measured metadata semantics changed")
			}
			if strings.Contains(logs.String(), "PRIVATE-SENTINEL") {
				t.Fatal("router output leaked to logs")
			}
		})
	}
}
