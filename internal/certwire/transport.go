// Package certwire provides the dedicated, non-retrying SSH/SFTP path for
// planned certificate capture. No driver capability or active caller uses it.
package certwire

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"strconv"
	"sync"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"

	"github.com/BlackVS/gonetik/internal/certcapture"
	"github.com/BlackVS/gonetik/internal/certcontainer"
	"github.com/BlackVS/gonetik/internal/driver"
)

const (
	maxSetup     = 10 * time.Second
	maxOperation = 30 * time.Second
	maxOutput    = 2 << 20
	maxCommand   = 64 << 10
)

var (
	ErrConnect = errors.New("certificate transport connection failed")
	ErrCommand = errors.New("certificate transport command failed")
	ErrRead    = errors.New("certificate transport file read failed")
	ErrLimit   = errors.New("certificate transport limit exceeded")
	ErrInput   = errors.New("certificate transport input is invalid")
	ErrBusy    = errors.New("certificate transport operation already active")
)

// Transport owns one dedicated connection. Operations must be serial; a busy
// connection fails immediately. The caller must Close even after a failure.
type Transport struct {
	conn    *ssh.Client
	raw     net.Conn
	timeout time.Duration
	busy    chan struct{}
}

func bounded(configured, maximum time.Duration) time.Duration {
	if configured == 0 || configured > maximum {
		return maximum
	}
	return configured
}

// Dial uses only the supplied credential material. HostKeyCallback must be the
// caller's existing pinned policy, never a new enrollment or insecure fallback.
// The callback is trusted local code and must return promptly. ctx bounds setup;
// subsequent operations each have their own context and capped deadline.
func Dial(ctx context.Context, target driver.Target) (*Transport, error) {
	if target.Address == "" || target.Username == "" || target.HostKeyCallback == nil || target.Port < 0 || target.Port > 65535 || target.SSHTimeout < 0 || target.CommandTimeout < 0 {
		return nil, ErrInput
	}
	var auth []ssh.AuthMethod
	if len(target.KeyPEM) > 0 {
		var signer ssh.Signer
		var err error
		if target.KeyPass != "" {
			signer, err = ssh.ParsePrivateKeyWithPassphrase(target.KeyPEM, []byte(target.KeyPass))
		} else {
			signer, err = ssh.ParsePrivateKey(target.KeyPEM)
		}
		if err != nil {
			return nil, ErrConnect
		}
		auth = append(auth, ssh.PublicKeys(signer))
	}
	if target.Password != "" {
		auth = append(auth, ssh.Password(target.Password))
	}
	if len(auth) == 0 {
		return nil, ErrInput
	}
	port := target.Port
	if port == 0 {
		port = 22
	}
	address := net.JoinHostPort(target.Address, strconv.Itoa(port))
	ctx, cancel := context.WithTimeout(ctx, bounded(target.SSHTimeout, maxSetup))
	defer cancel()
	raw, err := (&net.Dialer{}).DialContext(ctx, "tcp", address)
	if err != nil {
		return nil, ErrConnect
	}
	stop := context.AfterFunc(ctx, func() { _ = raw.Close() })
	defer stop()
	deadline, _ := ctx.Deadline()
	if raw.SetDeadline(deadline) != nil {
		raw.Close()
		return nil, ErrConnect
	}
	c, channels, requests, err := ssh.NewClientConn(raw, address, &ssh.ClientConfig{User: target.Username, Auth: auth, HostKeyCallback: target.HostKeyCallback})
	if err != nil || expired(ctx) {
		raw.Close()
		return nil, ErrConnect
	}
	if !stop() || raw.SetDeadline(time.Time{}) != nil {
		raw.Close()
		c.Close()
		return nil, ErrConnect
	}
	return &Transport{conn: ssh.NewClient(c, channels, requests), raw: raw, timeout: bounded(target.CommandTimeout, maxOperation), busy: make(chan struct{}, 1)}, nil
}

// Close discards remote diagnostics, including errors during teardown.
func (t *Transport) Close() error {
	if t != nil && t.raw != nil {
		_ = t.raw.Close()
	}
	if t != nil && t.conn != nil {
		_ = t.conn.Close()
	}
	return nil
}

// A socket deadline may fire before the context timer goroutine sets Err.
// Check the monotonic deadline too before accepting a completed operation.
func expired(ctx context.Context) bool {
	deadline, hasDeadline := ctx.Deadline()
	return ctx.Err() != nil || (hasDeadline && !time.Now().Before(deadline))
}

func (t *Transport) interrupted(ctx context.Context) bool {
	if expired(ctx) {
		_ = t.Close()
		return true
	}
	return false
}

func (t *Transport) begin(ctx context.Context) (context.Context, func(), error) {
	if t == nil || t.raw == nil || t.conn == nil {
		return nil, nil, ErrInput
	}
	select {
	case t.busy <- struct{}{}:
	default:
		return nil, nil, ErrBusy
	}
	ctx, cancel := context.WithTimeout(ctx, t.timeout)
	stop := context.AfterFunc(ctx, func() { _ = t.raw.Close() })
	finish := func() { stop(); cancel(); _ = t.raw.SetDeadline(time.Time{}); <-t.busy }
	deadline, _ := ctx.Deadline()
	if t.interrupted(ctx) || t.raw.SetDeadline(deadline) != nil {
		finish()
		return nil, nil, ErrConnect
	}
	return ctx, finish, nil
}

// Exec never logs, reconnects or retries. A successful result is untrusted
// RouterOS output: the future orchestrator must parse its expected response and
// reject RouterOS failures even if the SSH exit status was zero.
func (t *Transport) Exec(ctx context.Context, command string) ([]byte, error) {
	if command == "" || len(command) > maxCommand {
		return nil, ErrInput
	}
	ctx, finish, err := t.begin(ctx)
	if err != nil {
		return nil, err
	}
	defer finish()
	out := &budgetWriter{limit: maxOutput, retain: true, close: t.Close}
	session, err := t.conn.NewSession()
	if err != nil {
		return nil, ErrCommand
	}
	defer session.Close()
	session.Stdout, session.Stderr = out, out
	err = session.Run(command)
	_ = session.Close()
	data, exceeded := out.result()
	if exceeded {
		return nil, ErrLimit
	}
	if t.interrupted(ctx) || err != nil {
		return nil, ErrCommand
	}
	return data, nil
}

// Read returns bounded, UNVERIFIED bytes only from an intent's planned path.
// File identity/ownership checkpoints and final verification belong to the
// future orchestrator; size checks here do not establish ownership or validity.
func (t *Transport) Read(ctx context.Context, intent *certcapture.Intent, role certcapture.Role) ([]byte, error) {
	if intent == nil {
		return nil, ErrInput
	}
	m := intent.Metadata()
	name := m.ArtifactName
	switch role {
	case certcapture.Probe:
		name = m.ProbeName
	case certcapture.ArtifactFile:
	default:
		return nil, ErrInput
	}
	// Metadata is a scalar copy; only the opaque intent can supply this path.
	if name == "" {
		return nil, ErrInput
	}
	ctx, finish, err := t.begin(ctx)
	if err != nil {
		return nil, err
	}
	defer finish()
	diagnostics := &budgetWriter{limit: maxOutput, close: t.Close}
	sc, err := sftp.NewClient(t.conn, sftp.UseConcurrentReads(false), sftp.CopyStderrTo(diagnostics))
	if err != nil {
		_, exceeded := diagnostics.result()
		if exceeded {
			return nil, ErrLimit
		}
		return nil, ErrRead
	}
	defer sc.Close()
	stat, err := sc.Lstat(name)
	if err != nil || !stat.Mode().IsRegular() {
		return nil, ErrRead
	}
	if stat.Size() < 1 || stat.Size() > certcontainer.MaxBytes {
		return nil, ErrLimit
	}
	f, err := sc.Open(name)
	if err != nil {
		return nil, ErrRead
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !opened.Mode().IsRegular() || opened.Size() != stat.Size() {
		return nil, ErrRead
	}
	data, err := io.ReadAll(io.LimitReader(f, certcontainer.MaxBytes+1))
	if len(data) > certcontainer.MaxBytes {
		return nil, ErrLimit
	}
	if err != nil || int64(len(data)) != opened.Size() {
		return nil, ErrRead
	}
	after, err := f.Stat()
	if err != nil || !after.Mode().IsRegular() || after.Size() != opened.Size() {
		return nil, ErrRead
	}
	// Teardown can itself wait on a remote acknowledgment. Complete it while
	// the operation deadline is active, then reject late cancellation as well.
	if f.Close() != nil {
		return nil, ErrRead
	}
	if sc.Close() != nil {
		return nil, ErrRead
	}
	_, exceeded := diagnostics.result()
	if exceeded {
		return nil, ErrLimit
	}
	if t.interrupted(ctx) {
		return nil, ErrRead
	}
	return data, nil
}

type budgetWriter struct {
	mu               sync.Mutex
	buffer           bytes.Buffer
	limit, used      int
	retain, exceeded bool
	close            func() error
}

func (w *budgetWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if len(p) > w.limit-w.used {
		w.exceeded = true
		_ = w.close()
		return 0, io.ErrShortWrite
	}
	w.used += len(p)
	if w.retain {
		return w.buffer.Write(p)
	}
	return len(p), nil
}
func (w *budgetWriter) result() ([]byte, bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buffer.Bytes(), w.exceeded
}
