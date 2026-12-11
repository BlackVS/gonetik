package routeros

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/BlackVS/gonetik/internal/certcapture"
	"github.com/BlackVS/gonetik/internal/certcontainer"
	"github.com/BlackVS/gonetik/internal/driver"
	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
)

const captureSentinel = "PRIVATE-CAPTURE-SENTINEL"

type captureTestJournal struct {
	mu                                    sync.Mutex
	intent                                *certcapture.Intent
	source                                certcapture.Source
	prepared                              bool
	lost                                  atomic.Bool
	prepareFail, observeFail, cleanupFail bool
	mutateSource                          bool
	receipts                              map[certcapture.Role]certcapture.FileReceipt
	states                                map[certcapture.Role]certcapture.Cleanup
	observeHook                           func(certcapture.FileReceipt)
	recordHook                            func()
}

func (j *captureTestJournal) CheckLease(ctx context.Context, b certcapture.Binding) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if j.lost.Load() || b.DeviceID != 7 || b.InstanceID != strings.Repeat("a", 32) {
		return errors.New(captureSentinel)
	}
	return nil
}
func (j *captureTestJournal) Prepare(ctx context.Context, i *certcapture.Intent, s certcapture.Source) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.intent = i
	j.source = copyCaptureSource(s)
	if j.prepareFail {
		return errors.New(captureSentinel)
	}
	j.prepared = true
	if j.mutateSource {
		if s.Trusted != nil {
			*s.Trusted = !*s.Trusted
		}
		if len(s.TrustStore) > 0 {
			s.TrustStore[0] = "mutated"
		}
	}
	return nil
}
func (j *captureTestJournal) Observe(ctx context.Context, r certcapture.FileReceipt) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	j.mu.Lock()
	if j.observeFail {
		j.mu.Unlock()
		return errors.New(captureSentinel)
	}
	if j.receipts == nil {
		j.receipts = map[certcapture.Role]certcapture.FileReceipt{}
	}
	if old, ok := j.receipts[r.Role]; ok && old != r {
		j.mu.Unlock()
		return errors.New(captureSentinel)
	}
	j.receipts[r.Role] = r
	hook := j.observeHook
	j.mu.Unlock()
	if hook != nil {
		hook(r)
	}
	return nil
}
func (j *captureTestJournal) RecordCleanup(ctx context.Context, id string, role certcapture.Role, state certcapture.Cleanup) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.cleanupFail {
		return errors.New(captureSentinel)
	}
	if j.intent == nil || j.intent.Metadata().OperationID != id {
		return errors.New(captureSentinel)
	}
	if j.states == nil {
		j.states = map[certcapture.Role]certcapture.Cleanup{}
	}
	j.states[role] = state
	if j.recordHook != nil {
		j.recordHook()
	}
	return nil
}

// The loopback peer produces the measured modern profile using standard Go
// crypto, with the actual fresh password received on the export command. No
// external executable, production key or unencrypted private-key file is used.
func captureDER(v any) []byte {
	b, e := asn1.Marshal(v)
	if e != nil {
		panic(e)
	}
	return b
}
func captureSeq(parts ...[]byte) []byte {
	return captureDER(asn1.RawValue{Tag: 16, IsCompound: true, Bytes: bytes.Join(parts, nil)})
}
func captureOID(text string) []byte {
	var id asn1.ObjectIdentifier
	for _, s := range strings.Split(text, ".") {
		n, _ := strconv.Atoi(s)
		id = append(id, n)
	}
	return captureDER(id)
}
func captureWrap(oid string, value []byte) []byte {
	return captureSeq(captureOID(oid), captureDER(asn1.RawValue{Class: 2, Tag: 0, IsCompound: true, Bytes: value}))
}
func capturePFX(cert, key []byte, password string, includeKey bool) []byte {
	const dataOID = "1.2.840.113549.1.7.1"
	bag := captureWrap("1.2.840.113549.1.12.10.1.3", captureWrap("1.2.840.113549.1.9.22.1", captureDER(cert)))
	safes := [][]byte{captureWrap(dataOID, captureDER(captureSeq(bag)))}
	if includeKey {
		salt := []byte("capture-test-salt")
		iv := bytes.Repeat([]byte{3}, 16)
		derived, _ := pbkdf2.Key(sha256.New, password, salt, 2048, 32)
		block, _ := aes.NewCipher(derived)
		plain := captureSeq(captureWrap("1.2.840.113549.1.12.10.1.1", key))
		padding := 16 - len(plain)%16
		plain = append(plain, bytes.Repeat([]byte{byte(padding)}, padding)...)
		encrypted := make([]byte, len(plain))
		cipher.NewCBCEncrypter(block, iv).CryptBlocks(encrypted, plain)
		prf := captureSeq(captureOID("1.2.840.113549.2.9"), captureDER(asn1.NullRawValue))
		algorithm := captureSeq(captureOID("1.2.840.113549.1.5.13"), captureSeq(captureSeq(captureOID("1.2.840.113549.1.5.12"), captureSeq(captureDER(salt), captureDER(2048), prf)), captureSeq(captureOID("2.16.840.1.101.3.4.1.42"), captureDER(iv))))
		safes = append(safes, captureWrap("1.2.840.113549.1.7.6", captureSeq(captureDER(0), captureSeq(captureOID(dataOID), algorithm, captureDER(asn1.RawValue{Class: 2, Tag: 0, Bytes: encrypted})))))
	}
	auth := captureSeq(safes...)
	fields := [][]byte{captureDER(3), captureWrap(dataOID, captureDER(auth))}
	if password != "" {
		// PKCS12 SHA-256 MAC key: one output block, so no subsequent I update.
		bmp := make([]byte, 2*len(password)+2)
		for n := range len(password) {
			bmp[2*n+1] = password[n]
		}
		expand := func(in []byte) []byte {
			out := make([]byte, 64*((len(in)+63)/64))
			for n := range out {
				out[n] = in[n%len(in)]
			}
			return out
		}
		salt := []byte("capture-mac-salt")
		material := append(bytes.Repeat([]byte{3}, 64), expand(salt)...)
		material = append(material, expand(bmp)...)
		a := sha256.Sum256(material)
		for range 2047 {
			a = sha256.Sum256(a[:])
		}
		h := hmac.New(sha256.New, a[:])
		h.Write(auth)
		fields = append(fields, captureSeq(captureSeq(captureSeq(captureOID("2.16.840.1.101.3.4.2.1"), captureDER(asn1.NullRawValue)), captureDER(h.Sum(nil))), captureDER(salt), captureDER(2048)))
	}
	return captureSeq(fields...)
}

type capturePeerFile struct {
	id, name string
	data     []byte
	size     int64
}
type capturePeer struct {
	sftpCalls                                                                        atomic.Int32
	breakCleanupProbe                                                                bool
	mu                                                                               sync.Mutex
	j                                                                                *captureTestJournal
	certificate                                                                      driver.Certificate
	der, key                                                                         []byte
	files                                                                            map[string]capturePeerFile
	connections, exports, privateExports, removals, sourceReads, reads               atomic.Int32
	orderFailed                                                                      atomic.Bool
	missingKey, oversized, truncated, failExport, failRemove, exportStall, readStall bool
	entered                                                                          chan struct{}
	enterOnce                                                                        sync.Once
	onSource                                                                         func(int32)
	onFiles                                                                          func()
}

func newCapturePeer(t *testing.T, j *captureTestJournal, ca, known bool) (*capturePeer, driver.Target, string, CertificateCaptureRequest) {
	t.Helper()
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "capture.invalid"}, NotBefore: time.Unix(0, 0), NotAfter: time.Unix(1, 0), BasicConstraintsValid: known, IsCA: ca, KeyUsage: x509.KeyUsageDigitalSignature}
	if ca {
		template.KeyUsage |= x509.KeyUsageCertSign
	}
	der, e := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if e != nil {
		t.Fatal(e)
	}
	private, e := x509.MarshalPKCS8PrivateKey(key)
	if e != nil {
		t.Fatal(e)
	}
	_, hostPrivate, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	signer, e := ssh.NewSignerFromKey(hostPrivate)
	if e != nil {
		t.Fatal(e)
	}
	truth := true
	peer := &capturePeer{j: j, der: der, key: private, files: map[string]capturePeerFile{}, entered: make(chan struct{}), certificate: driver.Certificate{ID: "*1", Name: `quoted "$; certificate`, Fingerprint: hex.EncodeToString(sha256Bytes(der)), PrivateKey: &truth, Trusted: &truth, TrustStore: []string{"www"}}}
	cfg := &ssh.ServerConfig{PasswordCallback: func(_ ssh.ConnMetadata, p []byte) (*ssh.Permissions, error) {
		if string(p) != "synthetic-password" {
			return nil, errors.New(captureSentinel)
		}
		return nil, nil
	}}
	cfg.AddHostKey(signer)
	ln, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	var mu sync.Mutex
	var conns []net.Conn
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			raw, e := ln.Accept()
			if e != nil {
				return
			}
			mu.Lock()
			conns = append(conns, raw)
			mu.Unlock()
			peer.connections.Add(1)
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer raw.Close()
				conn, channels, requests, e := ssh.NewServerConn(raw, cfg)
				if e != nil {
					return
				}
				defer conn.Close()
				done := make(chan struct{})
				go func() { conn.Wait(); close(done) }()
				go ssh.DiscardRequests(requests)
				for incoming := range channels {
					ch, reqs, e := incoming.Accept()
					if e != nil {
						return
					}
					wg.Add(1)
					go func() {
						defer wg.Done()
						defer ch.Close()
						for req := range reqs {
							switch req.Type {
							case "exec":
								var v struct{ Command string }
								if ssh.Unmarshal(req.Payload, &v) != nil {
									return
								}
								req.Reply(true, nil)
								peer.command(ch, v.Command, done)
								return
							case "subsystem":
								if peer.breakCleanupProbe && peer.sftpCalls.Add(1) == 3 {
									raw.Close()
									return
								}
								req.Reply(true, nil)
								server := sftp.NewRequestServer(ch, sftp.Handlers{FileGet: &capturePeerFS{peer: peer, done: done}, FileList: &capturePeerFS{peer: peer, done: done}})
								defer server.Close()
								server.Serve()
								return
							default:
								req.Reply(false, nil)
							}
						}
					}()
				}
			}()
		}
	}()
	t.Cleanup(func() {
		ln.Close()
		mu.Lock()
		for _, c := range conns {
			c.Close()
		}
		mu.Unlock()
		finished := make(chan struct{})
		go func() { wg.Wait(); close(finished) }()
		select {
		case <-finished:
		case <-time.After(3 * time.Second):
			t.Error("capture peer did not stop")
		}
	})
	host, port, _ := net.SplitHostPort(ln.Addr().String())
	n, _ := strconv.Atoi(port)
	target := driver.Target{Address: host, Port: n, Username: "synthetic", Password: "synthetic-password", HostKeyCallback: func(string, net.Addr, ssh.PublicKey) error { panic("TOFU callback must not be invoked") }, SSHTimeout: time.Second, CommandTimeout: 2 * time.Second}
	pin := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey())))
	request := CertificateCaptureRequest{Binding: certcapture.Binding{DeviceID: 7, InstanceID: strings.Repeat("a", 32)}, Selection: certcapture.Selection{SHA256: sha256.Sum256(der), Mode: certcontainer.PublicOnly}, PinnedHostKey: pin}
	return peer, target, pin, request
}
func sha256Bytes(b []byte) []byte { sum := sha256.Sum256(b); return sum[:] }

var captureExportName = regexp.MustCompile(`file-name="(gonetik-cert-[0-9a-f]{32}-(probe|artifact))"`)
var capturePassword = regexp.MustCompile(`export-passphrase="([0-9a-f]{64})"`)

func captureReply(ch ssh.Channel, text string) {
	io.WriteString(ch, text)
	ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Code uint32 }{0}))
}
func (p *capturePeer) command(ch ssh.Channel, command string, done <-chan struct{}) {
	switch command {
	case captureVersionCommand:
		captureReply(ch, captureVersionBegin+"\n7.24.2 (stable)\n"+captureVersionEnd)
		return
	case certificateCommand:
		n := p.sourceReads.Add(1)
		if p.onSource != nil {
			p.onSource(n)
		}
		p.mu.Lock()
		c := p.certificate
		raw, _ := json.Marshal([]map[string]any{{".id": c.ID, "name": c.Name, "fingerprint": c.Fingerprint, "private-key": c.PrivateKey, "smart-card-key": c.SmartCardKey, "authority": c.Authority, "trusted": c.Trusted, "trust-store": c.TrustStore}})
		p.mu.Unlock()
		captureReply(ch, certificateBegin+"\n"+string(raw)+"\n"+certificateEnd)
		return
	case captureFilesCommand:
		if p.onFiles != nil {
			p.onFiles()
		}
		p.mu.Lock()
		rows := make([]map[string]any, 0)
		for _, f := range p.files {
			rows = append(rows, map[string]any{".id": f.id, "name": f.name, "size": f.size, "type": ".p12"})
		}
		p.mu.Unlock()
		raw, _ := json.Marshal(rows)
		captureReply(ch, captureFilesBegin+"\n"+string(raw)+"\n"+captureFilesEnd)
		return
	}
	if strings.Contains(command, "/certificate export-certificate ") {
		p.j.mu.Lock()
		prepared := p.j.prepared
		i := p.j.intent
		p.j.mu.Unlock()
		if !prepared || i == nil {
			p.orderFailed.Store(true)
			captureReply(ch, captureSentinel)
			return
		}
		name := captureExportName.FindStringSubmatch(command)
		if len(name) != 3 {
			captureReply(ch, captureSentinel)
			return
		}
		password := ""
		if match := capturePassword.FindStringSubmatch(command); match != nil {
			password = match[1]
		}
		p.mu.Lock()
		fingerprint := p.certificate.Fingerprint
		p.mu.Unlock()
		if !strings.Contains(command, `fingerprint] = "`+fingerprint+`"`) {
			captureReply(ch, "")
			return
		}
		if (name[2] == "probe" && password != "") || (name[2] == "artifact" && i.Metadata().Selection.Mode == certcontainer.PrivateKeyRequired && len(password) != 64) {
			p.orderFailed.Store(true)
			captureReply(ch, captureSentinel)
			return
		}
		p.exports.Add(1)
		if password != "" {
			p.privateExports.Add(1)
		}
		data := capturePFX(p.der, p.key, password, password != "" && !p.missingKey)
		if p.oversized {
			data = bytes.Repeat([]byte{7}, certcontainer.MaxBytes+1)
		}
		size := int64(len(data))
		if p.truncated {
			data = data[:len(data)/2]
		}
		p.mu.Lock()
		full := name[1] + ".p12"
		p.files[full] = capturePeerFile{id: "**opaque$id-" + name[2], name: full, data: data, size: size}
		p.mu.Unlock()
		if p.exportStall {
			p.enterOnce.Do(func() { close(p.entered) })
			<-done
			return
		}
		if p.failExport {
			captureReply(ch, "failure: "+captureSentinel+" "+password)
			return
		}
		captureReply(ch, captureExportOK)
		return
	}
	if strings.Contains(command, "/file remove ") {
		if p.failRemove {
			captureReply(ch, captureSentinel)
			return
		}
		p.mu.Lock()
		defer p.mu.Unlock()
		for name, f := range p.files {
			quoted := quoteCaptureTest(f.id)
			if strings.Contains(command, "/file remove "+quoted) && strings.Contains(command, `name] = `+quoteCaptureTest(f.name)) && strings.Contains(command, `size] = `+strconv.FormatInt(f.size, 10)) {
				delete(p.files, name)
				p.removals.Add(1)
				captureReply(ch, captureRemoveOK)
				return
			}
		}
		captureReply(ch, "")
		return
	}
	captureReply(ch, captureSentinel)
}
func quoteCaptureTest(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`, `$`, `\$`).Replace(s) + `"`
}

type capturePeerInfo struct{ capturePeerFile }

func (f capturePeerInfo) Name() string       { return f.name }
func (f capturePeerInfo) Size() int64        { return f.size }
func (f capturePeerInfo) Mode() os.FileMode  { return 0600 }
func (f capturePeerInfo) ModTime() time.Time { return time.Time{} }
func (f capturePeerInfo) IsDir() bool        { return false }
func (f capturePeerInfo) Sys() any           { return nil }

type capturePeerList struct{ os.FileInfo }

func (l capturePeerList) ListAt(out []os.FileInfo, off int64) (int, error) {
	if off != 0 {
		return 0, io.EOF
	}
	out[0] = l.FileInfo
	return 1, io.EOF
}

type capturePeerFS struct {
	peer *capturePeer
	done <-chan struct{}
}

func (f *capturePeerFS) Filelist(r *sftp.Request) (sftp.ListerAt, error) {
	f.peer.mu.Lock()
	defer f.peer.mu.Unlock()
	file, ok := f.peer.files[strings.TrimPrefix(r.Filepath, "/")]
	if !ok {
		return nil, os.ErrNotExist
	}
	return capturePeerList{capturePeerInfo{file}}, nil
}
func (f *capturePeerFS) Fileread(r *sftp.Request) (io.ReaderAt, error) {
	f.peer.mu.Lock()
	file, ok := f.peer.files[strings.TrimPrefix(r.Filepath, "/")]
	f.peer.mu.Unlock()
	if !ok {
		return nil, os.ErrNotExist
	}
	if f.peer.readStall && f.peer.reads.Add(1) == 1 {
		f.peer.enterOnce.Do(func() { close(f.peer.entered) })
		return &captureStalledReader{done: f.done}, nil
	}
	return bytes.NewReader(append([]byte(nil), file.data...)), nil
}

type captureStalledReader struct{ done <-chan struct{} }

func (r *captureStalledReader) ReadAt([]byte, int64) (int, error) { <-r.done; return 0, io.EOF }

func TestCertificateCapturePublicAndPrivate(t *testing.T) {
	for _, mode := range []certcontainer.Mode{certcontainer.PublicOnly, certcontainer.PrivateKeyRequired} {
		t.Run(fmt.Sprint(mode), func(t *testing.T) {
			j := &captureTestJournal{mutateSource: true}
			p, target, pin, request := newCapturePeer(t, j, false, true)
			request.Selection.Mode = mode
			result, e := CaptureCertificate(context.Background(), target, request, j)
			if e != nil {
				t.Fatal(e)
			}
			if result.Artifact == nil || result.Artifact.Report().HasPrivateKey != (mode == certcontainer.PrivateKeyRequired) || result.Source.PinnedHostKey != pin || !reflectCaptureSource(result.Source, j.source) {
				t.Fatal("verified capture or source binding missing")
			}
			want := int32(1)
			if mode == certcontainer.PrivateKeyRequired {
				want = 2
			}
			if p.exports.Load() != want || p.removals.Load() != want || p.orderFailed.Load() {
				t.Fatal("wrong export/cleanup ordering")
			}
			for _, state := range result.Cleanup {
				if state != certcapture.CleanupRemoved {
					t.Fatal("cleanup did not complete")
				}
			}
			pass, _ := result.Intent.Password()
			if mode == certcontainer.PrivateKeyRequired && len(pass) != 64 {
				t.Fatal("fresh password missing")
			}
			if strings.Contains(fmt.Sprintf("%+v", result), pass) && pass != "" {
				t.Fatal("secret exposed through result formatting")
			}
		})
	}
}
func reflectCaptureSource(a, b certcapture.Source) bool {
	return a.OSVersion == b.OSVersion && a.Name == b.Name && a.CertificateID == b.CertificateID && a.PinnedHostKey == b.PinnedHostKey && strings.Join(a.TrustStore, ",") == strings.Join(b.TrustStore, ",") && a.Trusted != nil && b.Trusted != nil && *a.Trusted == *b.Trusted
}

func TestCertificateCaptureAuthorityAndMissingKey(t *testing.T) {
	for _, tc := range []struct {
		name                      string
		ca, known, allow, missing bool
		want                      error
		exports                   int32
	}{{"leaf", false, true, false, false, nil, 2}, {"ca-denied", true, true, false, false, certcapture.ErrPrivateCA, 1}, {"ca-approved", true, true, true, false, nil, 2}, {"unknown-denied", false, false, false, false, certcapture.ErrPrivateCA, 1}, {"unknown-approved", false, false, true, false, nil, 2}, {"missing-key", false, true, false, true, ErrCertificateCaptureVerify, 2}} {
		t.Run(tc.name, func(t *testing.T) {
			j := &captureTestJournal{}
			p, target, _, r := newCapturePeer(t, j, tc.ca, tc.known)
			r.Selection.Mode = certcontainer.PrivateKeyRequired
			r.Selection.AllowPrivateCA = tc.allow
			p.missingKey = tc.missing
			result, e := CaptureCertificate(context.Background(), target, r, j)
			if !errors.Is(e, tc.want) {
				t.Fatalf("got %v want %v", e, tc.want)
			}
			if (e != nil && result.Artifact != nil) || p.exports.Load() != tc.exports || p.orderFailed.Load() {
				t.Fatal("authority gate or verification bypassed")
			}
			if tc.exports == 1 && p.privateExports.Load() != 0 {
				t.Fatal("unauthorized private export")
			}
		})
	}
}

func TestCertificateCaptureFailuresBeforeWrite(t *testing.T) {
	for _, stage := range []string{"lease", "prepare", "pin", "selection", "namespace"} {
		t.Run(stage, func(t *testing.T) {
			j := &captureTestJournal{}
			p, target, _, r := newCapturePeer(t, j, false, true)
			switch stage {
			case "lease":
				j.lost.Store(true)
			case "prepare":
				j.prepareFail = true
			case "pin":
				r.PinnedHostKey = ""
			case "selection":
				r.Selection.SHA256[0] ^= 1
			case "namespace":
				p.onFiles = func() {
					j.mu.Lock()
					i := j.intent
					j.mu.Unlock()
					if i != nil {
						m := i.Metadata()
						p.mu.Lock()
						p.files[m.ArtifactName] = capturePeerFile{id: "*foreign", name: m.ArtifactName, data: []byte("foreign"), size: 7}
						p.mu.Unlock()
					}
				}
			}
			result, e := CaptureCertificate(context.Background(), target, r, j)
			if e == nil || result.Artifact != nil || p.exports.Load() != 0 || p.removals.Load() != 0 {
				t.Fatal("preflight failure allowed writes")
			}
		})
	}
}

func TestCertificateCaptureJournalAndCleanupIndependence(t *testing.T) {
	for _, stage := range []string{"observe", "cleanup", "remove", "source", "replacement", "renamed"} {
		t.Run(stage, func(t *testing.T) {
			j := &captureTestJournal{}
			p, target, _, r := newCapturePeer(t, j, false, true)
			switch stage {
			case "observe":
				j.observeFail = true
			case "cleanup":
				j.cleanupFail = true
			case "remove":
				p.failRemove = true
			case "source":
				p.onSource = func(n int32) {
					if n == 2 {
						p.mu.Lock()
						p.certificate.Name = "changed"
						p.mu.Unlock()
					}
				}
			case "replacement", "renamed":
				p.onSource = func(n int32) {
					if n == 2 {
						p.mu.Lock()
						defer p.mu.Unlock()
						for name, f := range p.files {
							if stage == "renamed" {
								delete(p.files, name)
								f.name = "foreign-renamed.p12"
							} else {
								f.id = "*replacement"
								f.data = bytes.Repeat([]byte{7}, len(f.data))
							}
							p.files[f.name] = f
						}
					}
				}
			}
			result, e := CaptureCertificate(context.Background(), target, r, j)
			if stage == "source" || stage == "observe" {
				if e == nil || result.Artifact != nil {
					t.Fatal("failed capture returned artifact")
				}
			} else if e != nil || result.Artifact == nil {
				t.Fatalf("cleanup erased verified artifact: %v", e)
			}
			state := result.Cleanup[certcapture.ArtifactFile]
			if stage == "replacement" || stage == "renamed" {
				if state != certcapture.CleanupChanged || p.removals.Load() != 0 {
					t.Fatal("foreign object removed or ownership lost")
				}
			} else if stage == "source" {
				if state != certcapture.CleanupRemoved {
					t.Fatal("source failure skipped owned cleanup")
				}
			} else if state != certcapture.CleanupPending {
				t.Fatal("failed checkpoint/cleanup advertised success")
			}
		})
	}
}

func TestCertificateCaptureInterruptedAndUnconfirmedExport(t *testing.T) {
	for _, stage := range []string{"read", "export", "failed-ack"} {
		t.Run(stage, func(t *testing.T) {
			j := &captureTestJournal{}
			p, target, _, r := newCapturePeer(t, j, false, true)
			p.readStall = stage == "read"
			p.exportStall = stage == "export"
			p.failExport = stage == "failed-ack"
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if stage != "failed-ack" {
				go func() {
					select {
					case <-p.entered:
						cancel()
					case <-ctx.Done():
					}
				}()
			}
			result, e := CaptureCertificate(ctx, target, r, j)
			if e == nil || result.Artifact != nil || strings.Contains(e.Error(), captureSentinel) {
				t.Fatal("interrupted/unconfirmed export returned success or secret")
			}
			want := certcapture.CleanupPending
			if stage == "read" {
				want = certcapture.CleanupRemoved
			}
			if result.Cleanup[certcapture.ArtifactFile] != want {
				t.Fatal("incorrect independent cleanup result")
			}
			if stage != "read" && p.removals.Load() != 0 {
				t.Fatal("uncertain export was deleted")
			}
		})
	}
}

func TestCertificateCaptureBoundsSourceAndLeaseChange(t *testing.T) {
	var logs bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	defer slog.SetDefault(previous)
	for _, stage := range []string{"oversized", "truncated", "lease-lost", "fingerprint-guard"} {
		t.Run(stage, func(t *testing.T) {
			j := &captureTestJournal{}
			p, target, _, r := newCapturePeer(t, j, false, true)
			p.oversized = stage == "oversized"
			p.truncated = stage == "truncated"
			if stage == "lease-lost" {
				j.observeHook = func(certcapture.FileReceipt) { j.lost.Store(true) }
			}
			if stage == "fingerprint-guard" {
				var n atomic.Int32
				p.onFiles = func() {
					if n.Add(1) == 2 {
						p.mu.Lock()
						p.certificate.Fingerprint = strings.Repeat("b", 64)
						p.mu.Unlock()
					}
				}
			}
			result, e := CaptureCertificate(context.Background(), target, r, j)
			if e == nil || result.Artifact != nil {
				t.Fatal("invalid/changed capture succeeded")
			}
			if strings.Contains(e.Error(), captureSentinel) {
				t.Fatal("raw error leaked")
			}
			if stage == "lease-lost" && p.removals.Load() != 0 {
				t.Fatal("lost lease allowed cleanup mutation")
			}
			if stage == "fingerprint-guard" && p.exports.Load() != 0 {
				t.Fatal("changed identity exported")
			}
		})
	}
	if strings.Contains(logs.String(), captureSentinel) {
		t.Fatal("secret payload logged")
	}
}

func TestCaptureFilesStrictFramingAndRows(t *testing.T) {
	frame := func(body string) []byte { return []byte(captureFilesBegin + "\n" + body + "\n" + captureFilesEnd) }
	valid := `[{".id":"**opaque$id","name":"directory","type":"directory"},{".id":"*2","name":"artifact.p12","size":123,"type":".p12"}]`
	files, e := parseCaptureFiles(frame(valid))
	if e != nil || len(files) != 2 || files[0].SizeKnown || !files[1].SizeKnown || files[1].Size != 123 {
		t.Fatal("measured file metadata rejected or unknown size lost")
	}
	for _, body := range []string{
		`null`, `{}`, `[] []`, `[{".id":"*1","name":"x","size":-1}]`, `[{".id":"*1","name":"x","size":"12"}]`,
		`[{".id":"*1","name":"x","size":12,"size":12}]`, `[{".id":"*1","name":"x","contents":"secret"}]`,
		`[{".id":"*1","name":"x"},{".id":"*1","name":"y"}]`, `[{".id":"*1","name":"x"},{".id":"*2","name":"x"}]`,
		`[{".id":"bad\ncommand","name":"x"}]`, `[{"name":"x"}]`, `[{".id":"*1","name":"x","size":9223372036854775808}]`,
	} {
		if result, e := parseCaptureFiles(frame(body)); e == nil || result != nil {
			t.Fatal("ambiguous or malformed inventory accepted")
		}
	}
	for _, raw := range [][]byte{append([]byte("failure: "), frame("[]")...), append(frame("[]"), []byte("\nextra")...), []byte(captureFilesBegin + "\n[]"), bytes.Repeat([]byte{7}, certificateMaxBytes+1)} {
		if _, e := parseCaptureFiles(raw); e == nil {
			t.Fatal("incomplete/oversized framing accepted")
		}
	}
	rows := make([]map[string]any, certificateMaxRecords+1)
	for n := range rows {
		rows[n] = map[string]any{".id": fmt.Sprintf("*%x", n), "name": fmt.Sprint(n)}
	}
	raw, _ := json.Marshal(rows)
	if _, e := parseCaptureFiles(frame(string(raw))); e == nil {
		t.Fatal("record bound not enforced")
	}
}

func TestCertificateCapturePinFreshnessAndFlagKnowledge(t *testing.T) {
	j := &captureTestJournal{}
	p, target, _, request := newCapturePeer(t, j, false, true)
	if result, e := CaptureCertificate(context.Background(), target, request, nil); !errors.Is(e, ErrCertificateCaptureJournal) || result.Artifact != nil || p.connections.Load() != 0 {
		t.Fatal("missing journal reached the router")
	}
	_, otherKey, _ := ed25519.GenerateKey(rand.Reader)
	otherSigner, _ := ssh.NewSignerFromKey(otherKey)
	wrong := request
	wrong.PinnedHostKey = string(ssh.MarshalAuthorizedKey(otherSigner.PublicKey()))
	if result, e := CaptureCertificate(context.Background(), target, wrong, j); !errors.Is(e, ErrCertificateCaptureConnect) || result.Artifact != nil || p.exports.Load() != 0 {
		t.Fatal("pin mismatch allowed export")
	}
	request.Selection.Mode = certcontainer.PrivateKeyRequired
	first, e := CaptureCertificate(context.Background(), target, request, j)
	if e != nil {
		t.Fatal(e)
	}
	j.mu.Lock()
	j.prepared, j.intent, j.receipts, j.states = false, nil, nil, nil
	j.mu.Unlock()
	second, e := CaptureCertificate(context.Background(), target, request, j)
	if e != nil {
		t.Fatal(e)
	}
	pw1, _ := first.Intent.Password()
	pw2, _ := second.Intent.Password()
	if pw1 == pw2 || first.Intent.Metadata().OperationID == second.Intent.Metadata().OperationID {
		t.Fatal("capture reused an identity or secret")
	}
	for _, flag := range []string{"private-key", "smart-card-key", "authority"} {
		t.Run(flag, func(t *testing.T) {
			j := &captureTestJournal{}
			p, target, _, request := newCapturePeer(t, j, false, true)
			request.Selection.Mode = certcontainer.PrivateKeyRequired
			truth, falsity := true, false
			p.mu.Lock()
			switch flag {
			case "private-key":
				p.certificate.PrivateKey = &falsity
			case "smart-card-key":
				p.certificate.SmartCardKey = &truth
			case "authority":
				p.certificate.Authority = &truth
			}
			p.mu.Unlock()
			result, e := CaptureCertificate(context.Background(), target, request, j)
			if e == nil || result.Artifact != nil || p.privateExports.Load() != 0 {
				t.Fatal("reported key/authority restriction ignored")
			}
		})
	}
}

func TestCertificateCaptureUncertainAbsentAndCleanupSourceCopies(t *testing.T) {
	j := &captureTestJournal{}
	p, target, _, request := newCapturePeer(t, j, false, true)
	p.failExport = true
	p.onFiles = func() {
		if p.exports.Load() > 0 {
			p.mu.Lock()
			for name := range p.files {
				delete(p.files, name)
			}
			p.mu.Unlock()
		}
	}
	result, e := CaptureCertificate(context.Background(), target, request, j)
	if !errors.Is(e, ErrCertificateCaptureExport) || result.Cleanup[certcapture.ArtifactFile] != certcapture.CleanupPending || j.states[certcapture.ArtifactFile] != certcapture.CleanupPending {
		t.Fatal("temporarily absent unconfirmed export closed its obligation")
	}
	knownEmpty := certcapture.Source{TrustStore: []string{}}
	unknown := certcapture.Source{}
	if copyCaptureSource(knownEmpty).TrustStore == nil || copyCaptureSource(unknown).TrustStore != nil {
		t.Fatal("known empty and unknown trust context collapsed")
	}
}

func TestCertificateCaptureCancellationDuringCleanup(t *testing.T) {
	j := &captureTestJournal{}
	_, target, _, request := newCapturePeer(t, j, false, true)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	j.recordHook = cancel
	result, e := CaptureCertificate(ctx, target, request, j)
	if !errors.Is(e, ErrCertificateCaptureInterrupted) || result.Artifact != nil || result.Cleanup[certcapture.ArtifactFile] != certcapture.CleanupRemoved {
		t.Fatal("late cancellation published content or lost completed cleanup")
	}
}

func TestCertificateCaptureIndependentRoleCleanupConnections(t *testing.T) {
	j := &captureTestJournal{}
	p, target, _, request := newCapturePeer(t, j, false, true)
	request.Selection.Mode = certcontainer.PrivateKeyRequired
	p.breakCleanupProbe = true
	result, e := CaptureCertificate(context.Background(), target, request, j)
	if e != nil || result.Artifact == nil || result.Cleanup[certcapture.Probe] != certcapture.CleanupPending || result.Cleanup[certcapture.ArtifactFile] != certcapture.CleanupRemoved || p.removals.Load() != 1 {
		t.Fatalf("one broken cleanup connection suppressed the other role: %v %v", e, result.Cleanup)
	}
}
