package certwire

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"

	"github.com/BlackVS/gonetik/internal/certcapture"
	"github.com/BlackVS/gonetik/internal/certcontainer"
	"github.com/BlackVS/gonetik/internal/driver"
)

const sentinel = "PRIVATE-SENTINEL"

type peerOptions struct {
	handshake, channel            bool
	execRequest, subsystemRequest bool
	auth                          *ssh.ServerConfig
	exec                          func(ssh.Channel, string, <-chan struct{})
	subsystem                     func(ssh.Channel, <-chan struct{})
}
type peerCounts struct{ connections, commands, subsystems atomic.Int32 }

func peer(t *testing.T, opts peerOptions) (driver.Target, *peerCounts) {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	cfg := opts.auth
	if cfg == nil {
		cfg = &ssh.ServerConfig{PasswordCallback: func(meta ssh.ConnMetadata, p []byte) (*ssh.Permissions, error) {
			if meta.User() != "synthetic" || string(p) != "synthetic-password" {
				return nil, errors.New(sentinel)
			}
			return nil, nil
		}}
	}
	cfg.AddHostKey(signer)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	counts := &peerCounts{}
	var mu sync.Mutex
	var connections []net.Conn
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
			connections = append(connections, raw)
			mu.Unlock()
			counts.connections.Add(1)
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer raw.Close()
				if opts.handshake {
					io.Copy(io.Discard, raw)
					return
				}
				conn, channels, requests, e := ssh.NewServerConn(raw, cfg)
				if e != nil {
					return
				}
				defer conn.Close()
				done := make(chan struct{})
				go func() { conn.Wait(); close(done) }()
				go ssh.DiscardRequests(requests)
				for incoming := range channels {
					if opts.channel {
						<-done
						return
					}
					if incoming.ChannelType() != "session" {
						incoming.Reject(ssh.UnknownChannelType, "unsupported")
						continue
					}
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
								ssh.Unmarshal(req.Payload, &v)
								counts.commands.Add(1)
								if opts.execRequest {
									<-done
									return
								}
								req.Reply(true, nil)
								if opts.exec != nil {
									opts.exec(ch, v.Command, done)
								} else {
									io.WriteString(ch, "ok")
									ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Code uint32 }{0}))
								}
								return
							case "subsystem":
								counts.subsystems.Add(1)
								if opts.subsystemRequest {
									<-done
									return
								}
								if opts.subsystem == nil {
									req.Reply(false, nil)
									return
								}
								if opts.subsystem != nil {
									req.Reply(true, nil)
									opts.subsystem(ch, done)
								}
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
		for _, c := range connections {
			c.Close()
		}
		mu.Unlock()
		done := make(chan struct{})
		go func() { wg.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Error("loopback peer did not stop")
		}
	})
	host, port, _ := net.SplitHostPort(ln.Addr().String())
	p, _ := strconv.Atoi(port)
	return driver.Target{Address: host, Port: p, Username: "synthetic", Password: "synthetic-password", HostKeyCallback: ssh.FixedHostKey(signer.PublicKey()), SSHTimeout: time.Second, CommandTimeout: time.Second}, counts
}

func open(t *testing.T, target driver.Target) *Transport {
	t.Helper()
	c, e := Dial(context.Background(), target)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { c.Close() })
	return c
}
func intent(t *testing.T, mode certcontainer.Mode) *certcapture.Intent {
	t.Helper()
	i, e := certcapture.NewIntent(certcapture.Binding{DeviceID: 7, InstanceID: strings.Repeat("a", 32)}, certcapture.Selection{SHA256: sha256.Sum256([]byte("synthetic")), Mode: mode})
	if e != nil {
		t.Fatal(e)
	}
	return i
}

func TestPinnedCredentialsAndStaticFailures(t *testing.T) {
	target, counts := peer(t, peerOptions{})
	c := open(t, target)
	for range 2 {
		b, e := c.Exec(context.Background(), sentinel)
		if e != nil || string(b) != "ok" {
			t.Fatal("real exec failed")
		}
	}
	if counts.connections.Load() != 1 || counts.commands.Load() != 2 {
		t.Fatal("unexpected reconnect or command count")
	}
	badPassword := target
	badPassword.Password = sentinel
	if connection, e := Dial(context.Background(), badPassword); !errors.Is(e, ErrConnect) || connection != nil || strings.Contains(e.Error(), sentinel) {
		t.Fatal("failed password authentication leaked or succeeded")
	}
	c.Close()
	if b, e := c.Exec(context.Background(), sentinel); e == nil || b != nil || strings.Contains(e.Error(), sentinel) {
		t.Fatal("closed transport returned content or diagnostics")
	}
	_, wrong, _ := ed25519.GenerateKey(rand.Reader)
	signer, _ := ssh.NewSignerFromKey(wrong)
	target.HostKeyCallback = ssh.FixedHostKey(signer.PublicKey())
	if c, e := Dial(context.Background(), target); !errors.Is(e, ErrConnect) || c != nil {
		t.Fatal("wrong pin accepted")
	}
	target.HostKeyCallback = nil
	if _, e := Dial(context.Background(), target); !errors.Is(e, ErrInput) {
		t.Fatal("missing pin policy accepted")
	}
}

func TestSSHKeyCredentials(t *testing.T) {
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	public, _ := ssh.NewPublicKey(pub)
	cfg := &ssh.ServerConfig{PublicKeyCallback: func(_ ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
		if !bytes.Equal(k.Marshal(), public.Marshal()) {
			return nil, errors.New(sentinel)
		}
		return nil, nil
	}}
	target, _ := peer(t, peerOptions{auth: cfg})
	der, e := x509.MarshalPKCS8PrivateKey(key)
	if e != nil {
		t.Fatal(e)
	}
	target.KeyPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	target.Password = ""
	c := open(t, target)
	if b, e := c.Exec(context.Background(), sentinel); e != nil || string(b) != "ok" {
		t.Fatal("key authentication failed")
	}
	protected, e := ssh.MarshalPrivateKeyWithPassphrase(key, "synthetic", []byte("synthetic-key-password"))
	if e != nil {
		t.Fatal(e)
	}
	target.KeyPEM = pem.EncodeToMemory(protected)
	target.KeyPass = "synthetic-key-password"
	protectedConnection := open(t, target)
	if b, e := protectedConnection.Exec(context.Background(), sentinel); e != nil || string(b) != "ok" {
		t.Fatal("encrypted key authentication failed")
	}
	target.KeyPass = sentinel
	if c, e := Dial(context.Background(), target); !errors.Is(e, ErrConnect) || c != nil || strings.Contains(e.Error(), sentinel) {
		t.Fatal("wrong key passphrase accepted or leaked")
	}
	target.KeyPEM = []byte(sentinel)
	target.Password = "synthetic-password"
	if c, e := Dial(context.Background(), target); !errors.Is(e, ErrConnect) || c != nil || strings.Contains(e.Error(), sentinel) {
		t.Fatal("bad key fell back or leaked")
	}
}

func TestStalledHandshakeAndChannelBounded(t *testing.T) {
	serverContext, release := context.WithCancel(context.Background())
	defer release()
	for _, tc := range []struct {
		name string
		opts peerOptions
	}{{"handshake", peerOptions{handshake: true}}, {"exec-request", peerOptions{execRequest: true}}, {"authentication", peerOptions{auth: &ssh.ServerConfig{PasswordCallback: func(ssh.ConnMetadata, []byte) (*ssh.Permissions, error) {
		<-serverContext.Done()
		return nil, errors.New(sentinel)
	}}}}, {"channel", peerOptions{channel: true}}} {
		t.Run(tc.name, func(t *testing.T) {
			target, _ := peer(t, tc.opts)
			if tc.name == "authentication" {
				t.Cleanup(release)
			}
			target.SSHTimeout = 100 * time.Millisecond
			start := time.Now()
			if tc.name == "handshake" || tc.name == "authentication" {
				if _, e := Dial(context.Background(), target); !errors.Is(e, ErrConnect) {
					t.Fatal("stalled handshake accepted")
				}
			} else {
				c := open(t, target)
				ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
				defer cancel()
				if b, e := c.Exec(ctx, sentinel); !errors.Is(e, ErrCommand) || b != nil {
					t.Fatal("stalled channel accepted")
				}
			}
			if time.Since(start) > 2*time.Second {
				t.Fatal("transport setup was not bounded")
			}
		})
	}
}

func TestExecCancellationOverflowAndNoRetry(t *testing.T) {
	var logs bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	defer slog.SetDefault(previous)
	for _, tc := range []struct {
		name string
		run  func(ssh.Channel, string, <-chan struct{})
		want error
	}{
		{"exit-failure", func(ch ssh.Channel, _ string, _ <-chan struct{}) {
			io.WriteString(ch, sentinel)
			ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Code uint32 }{1}))
		}, ErrCommand},
		{"stdout-overflow", func(ch ssh.Channel, _ string, _ <-chan struct{}) {
			io.CopyN(ch, strings.NewReader(strings.Repeat("x", maxOutput+1)), maxOutput+1)
		}, ErrLimit},
		{"combined-overflow", func(ch ssh.Channel, _ string, _ <-chan struct{}) {
			io.WriteString(ch, strings.Repeat("x", maxOutput))
			io.WriteString(ch.Stderr(), sentinel)
		}, ErrLimit},
		{"stall", func(ch ssh.Channel, _ string, done <-chan struct{}) { io.WriteString(ch, sentinel); <-done }, ErrCommand},
	} {
		t.Run(tc.name, func(t *testing.T) {
			target, counts := peer(t, peerOptions{exec: tc.run})
			elapsedLimit := 2 * time.Second
			if tc.want == ErrLimit {
				// Allow a busy builder to deliver the bytes beyond 2 MiB
				// before the command deadline, including late stderr.
				target.CommandTimeout = 5 * time.Second
				elapsedLimit = target.CommandTimeout + time.Second
			} else if tc.name == "stall" {
				target.CommandTimeout = 150 * time.Millisecond
			}
			c := open(t, target)
			start := time.Now()
			b, e := c.Exec(context.Background(), sentinel)
			elapsed := time.Since(start)
			if !errors.Is(e, tc.want) || b != nil || strings.Contains(e.Error(), sentinel) {
				t.Fatalf("got %v, wanted %v without output (elapsed %v, timeout %v)", e, tc.want, elapsed, target.CommandTimeout)
			}
			if elapsed > elapsedLimit || counts.commands.Load() != 1 || counts.connections.Load() != 1 {
				t.Fatal("unbounded operation or automatic retry")
			}
		})
	}
	if strings.Contains(logs.String(), sentinel) {
		t.Fatal("secret command or output logged")
	}
}

type fileInfo struct {
	size int64
	mode os.FileMode
}

func (f fileInfo) Name() string       { return "synthetic" }
func (f fileInfo) Size() int64        { return f.size }
func (f fileInfo) Mode() os.FileMode  { return f.mode }
func (f fileInfo) ModTime() time.Time { return time.Time{} }
func (f fileInfo) IsDir() bool        { return f.mode.IsDir() }
func (f fileInfo) Sys() any           { return nil }

type listing struct{ info os.FileInfo }

func (l listing) ListAt(dst []os.FileInfo, offset int64) (int, error) {
	if offset != 0 {
		return 0, io.EOF
	}
	dst[0] = l.info
	return 1, io.EOF
}

type files struct {
	name                 string
	data                 []byte
	size                 int64
	mode                 os.FileMode
	changedStat          int32
	stats, reads         atomic.Int32
	stall                bool
	closeStall, endStall bool
	done                 <-chan struct{}
}

func (f *files) Filelist(r *sftp.Request) (sftp.ListerAt, error) {
	if strings.TrimPrefix(r.Filepath, "/") != f.name {
		return nil, errors.New(sentinel)
	}
	n := f.stats.Add(1)
	size := f.size
	if n == f.changedStat {
		size++
	}
	return listing{fileInfo{size: size, mode: f.mode}}, nil
}
func (f *files) Fileread(r *sftp.Request) (io.ReaderAt, error) {
	if strings.TrimPrefix(r.Filepath, "/") != f.name {
		return nil, errors.New(sentinel)
	}
	return f, nil
}
func (f *files) ReadAt(p []byte, off int64) (int, error) {
	f.reads.Add(1)
	if f.stall {
		<-f.done
		return 0, io.EOF
	}
	return bytes.NewReader(f.data).ReadAt(p, off)
}
func (f *files) Close() error {
	if f.closeStall {
		<-f.done
	}
	return nil
}
func (f *files) serve(ch ssh.Channel, done <-chan struct{}) {
	f.done = done
	s := sftp.NewRequestServer(ch, sftp.Handlers{FileGet: f, FileList: f})
	defer s.Close()
	s.Serve()
	if f.endStall {
		<-done
	}
}

func TestSFTPLateCancellationDiscardsBytes(t *testing.T) {
	for _, stage := range []string{"file-close", "subsystem-close"} {
		t.Run(stage, func(t *testing.T) {
			i := intent(t, certcontainer.PublicOnly)
			fs := &files{name: i.Metadata().ArtifactName, data: []byte("raw fixture"), size: 11, mode: 0600, closeStall: stage == "file-close", endStall: stage == "subsystem-close"}
			target, _ := peer(t, peerOptions{subsystem: fs.serve})
			target.CommandTimeout = 100 * time.Millisecond
			c := open(t, target)
			b, e := c.Read(context.Background(), i, certcapture.ArtifactFile)
			if !errors.Is(e, ErrRead) || b != nil {
				t.Fatalf("late cancellation returned bytes=%t error=%v", b != nil, e)
			}
		})
	}
}

func TestRealSFTPBoundedContent(t *testing.T) {
	for _, tc := range []struct {
		name    string
		data    []byte
		size    int64
		mode    os.FileMode
		changed int32
		want    error
	}{
		{"exact", []byte("raw fixture"), 11, 0600, 0, nil},
		{"exact-limit", bytes.Repeat([]byte{7}, certcontainer.MaxBytes), certcontainer.MaxBytes, 0600, 0, nil},
		{"empty", nil, 0, 0600, 0, ErrLimit},
		{"oversized-stat", nil, certcontainer.MaxBytes + 1, 0600, 0, ErrLimit},
		{"oversized-stream", bytes.Repeat([]byte{7}, certcontainer.MaxBytes+1), 1, 0600, 0, ErrLimit},
		{"truncated", []byte("cut"), 10, 0600, 0, ErrRead},
		{"changed-before-read", []byte("raw fixture"), 11, 0600, 2, ErrRead},
		{"changed-after-read", []byte("raw fixture"), 11, 0600, 3, ErrRead},
		{"directory", nil, 11, os.ModeDir | 0700, 0, ErrRead},
		{"symlink", nil, 11, os.ModeSymlink | 0600, 0, ErrRead},
	} {
		t.Run(tc.name, func(t *testing.T) {
			i := intent(t, certcontainer.PublicOnly)
			fs := &files{name: i.Metadata().ArtifactName, data: tc.data, size: tc.size, mode: tc.mode, changedStat: tc.changed}
			target, _ := peer(t, peerOptions{subsystem: fs.serve})
			c := open(t, target)
			b, e := c.Read(context.Background(), i, certcapture.ArtifactFile)
			if !errors.Is(e, tc.want) {
				t.Fatalf("got %v want %v", e, tc.want)
			}
			if e != nil && b != nil {
				t.Fatal("partial artifact returned")
			}
			if e == nil && !bytes.Equal(b, tc.data) {
				t.Fatal("successful bytes changed")
			}
			if tc.name == "oversized-stat" && fs.reads.Load() != 0 {
				t.Fatal("oversized file downloaded")
			}
		})
	}
}

func TestSFTPCancellationAndDiagnostics(t *testing.T) {
	for _, tc := range []struct {
		name      string
		subsystem func(ssh.Channel, <-chan struct{})
		want      error
	}{
		{"no-version", func(ch ssh.Channel, done <-chan struct{}) { <-done }, ErrRead},
		{"invalid-packet-length", func(ch ssh.Channel, _ <-chan struct{}) { ch.Write([]byte{0x7f, 0xff, 0xff, 0xff}) }, ErrRead},
		{"diagnostic-overflow", func(ch ssh.Channel, done <-chan struct{}) {
			io.CopyN(ch.Stderr(), strings.NewReader(strings.Repeat("x", maxOutput+1)), maxOutput+1)
			// Keep stdout open until the client enforces its diagnostic budget;
			// otherwise EOF can legitimately win before stderr is fully drained.
			<-done
		}, ErrLimit},
	} {
		t.Run(tc.name, func(t *testing.T) {
			target, counts := peer(t, peerOptions{subsystem: tc.subsystem})
			target.CommandTimeout = 150 * time.Millisecond
			elapsedLimit := 2 * time.Second
			if tc.want == ErrLimit {
				// Allow the peer to deliver the byte beyond the diagnostic
				// budget before the setup deadline on busy builders.
				target.CommandTimeout = 5 * time.Second
				elapsedLimit = target.CommandTimeout + time.Second
			}
			c := open(t, target)
			start := time.Now()
			b, e := c.Read(context.Background(), intent(t, certcontainer.PublicOnly), certcapture.ArtifactFile)
			elapsed := time.Since(start)
			if !errors.Is(e, tc.want) || b != nil {
				t.Fatalf("got %v wanted %v (elapsed %v, timeout %v)", e, tc.want, elapsed, target.CommandTimeout)
			}
			if elapsed > elapsedLimit {
				t.Fatal("SFTP setup unbounded")
			}
			if counts.connections.Load() != 1 || counts.subsystems.Load() != 1 {
				t.Fatal("expected one SSH connection and one SFTP subsystem request")
			}
		})
	}
	t.Run("subsystem-request", func(t *testing.T) {
		target, _ := peer(t, peerOptions{subsystemRequest: true})
		target.CommandTimeout = 100 * time.Millisecond
		c := open(t, target)
		start := time.Now()
		if b, e := c.Read(context.Background(), intent(t, certcontainer.PublicOnly), certcapture.ArtifactFile); !errors.Is(e, ErrRead) || b != nil {
			t.Fatal("stalled subsystem request accepted")
		}
		if time.Since(start) > time.Second {
			t.Fatal("subsystem request unbounded")
		}
	})
	i := intent(t, certcontainer.PrivateKeyRequired)
	fs := &files{name: i.Metadata().ProbeName, size: 10, mode: 0600, stall: true}
	target, _ := peer(t, peerOptions{subsystem: fs.serve})
	c := open(t, target)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		b, e := c.Read(ctx, i, certcapture.Probe)
		if b != nil {
			done <- errors.New("partial result")
			return
		}
		done <- e
	}()
	deadline := time.NewTimer(2 * time.Second)
	defer deadline.Stop()
	for fs.reads.Load() == 0 {
		select {
		case <-deadline.C:
			t.Fatal("read never started")
		case <-time.After(time.Millisecond):
		}
	}
	cancel()
	select {
	case e := <-done:
		if !errors.Is(e, ErrRead) {
			t.Fatal(e)
		}
	case <-time.After(time.Second):
		t.Fatal("cancel did not close stalled transfer")
	}
}

func TestInvalidPathsAndConcurrentOperations(t *testing.T) {
	target, counts := peer(t, peerOptions{exec: func(_ ssh.Channel, _ string, done <-chan struct{}) { <-done }})
	c := open(t, target)
	i := intent(t, certcontainer.PublicOnly)
	for _, test := range []struct {
		i    *certcapture.Intent
		role certcapture.Role
	}{{nil, certcapture.ArtifactFile}, {&certcapture.Intent{}, certcapture.ArtifactFile}, {i, certcapture.Probe}, {i, "../other"}} {
		if b, e := c.Read(context.Background(), test.i, test.role); !errors.Is(e, ErrInput) || b != nil {
			t.Fatal("unowned path accepted")
		}
	}
	if counts.subsystems.Load() != 0 {
		t.Fatal("invalid input opened a subsystem")
	}
	if b, e := c.Exec(context.Background(), strings.Repeat("x", maxCommand+1)); !errors.Is(e, ErrInput) || b != nil {
		t.Fatal("oversized command accepted")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() { defer close(done); c.Exec(ctx, sentinel) }()
	deadline := time.After(time.Second)
	for counts.commands.Load() == 0 {
		select {
		case <-deadline:
			t.Fatal("command did not start")
		case <-time.After(time.Millisecond):
		}
	}
	if b, e := c.Exec(context.Background(), sentinel); !errors.Is(e, ErrBusy) || b != nil {
		t.Fatal("overlapping operation accepted")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("command did not stop")
	}
}

type delayedTimerContext struct {
	context.Context
	at time.Time
}

func (c delayedTimerContext) Deadline() (time.Time, bool) { return c.at, true }

func TestDeadlinePrecedesContextTimer(t *testing.T) {
	// Model the observed interval between the socket deadline and the context
	// timer goroutine updating Err. This must close the connection immediately.
	ctx := delayedTimerContext{Context: context.Background(), at: time.Now().Add(-time.Second)}
	if ctx.Err() != nil {
		t.Fatal("timer has already fired")
	}
	local, remote := net.Pipe()
	defer local.Close()
	defer remote.Close()
	wire := &Transport{raw: local}
	if !wire.interrupted(ctx) {
		t.Fatal("expired clock accepted while context timer lags")
	}
	remote.SetReadDeadline(time.Now().Add(time.Second))
	var data [1]byte
	if _, e := remote.Read(data[:]); e != io.EOF {
		t.Fatal("deadline did not close the connection")
	}
}
