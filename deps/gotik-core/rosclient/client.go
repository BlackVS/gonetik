// Package rosclient is the SSH transport to a RouterOS device (see
// docs/ARCHITECTURE.md, "Connection model"): one ssh.Client per router, exec
// sessions per command from a bounded pool, keepalives,
// reconnect-and-retry-once, and mandatory host-key pinning. Commands run on
// exec channels without a PTY, so output arrives clean — no wrapping, no
// ANSI escapes.
package rosclient

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

const (
	keepaliveInterval = 30 * time.Second
	sessionPoolSize   = 4
)

// Client is a managed SSH connection to one RouterOS device. Safe for
// concurrent use; at most sessionPoolSize commands run at once.
type Client struct {
	cfg        Config
	sshConfig  *ssh.ClientConfig
	cmdTimeout time.Duration
	logger     *slog.Logger
	sem        chan struct{}

	mu   sync.Mutex
	conn *ssh.Client
	stop chan struct{} // stops the current conn's keepalive loop
}

// New validates auth material and builds a client. The connection itself is
// dialed lazily on first Run.
func New(cfg Config, logger *slog.Logger) (*Client, error) {
	if logger == nil {
		logger = slog.Default()
	}
	hostKeyCB, err := hostKeyCallback(cfg, logger)
	if err != nil {
		return nil, err
	}

	var auth []ssh.AuthMethod
	pem := cfg.KeyPEM
	if len(pem) == 0 && cfg.KeyFile != "" {
		pem, err = os.ReadFile(cfg.KeyFile)
		if err != nil {
			return nil, fmt.Errorf("read SSH key: %w", err)
		}
	}
	if len(pem) > 0 {
		var signer ssh.Signer
		if cfg.KeyPassphrase != "" {
			signer, err = ssh.ParsePrivateKeyWithPassphrase(pem, []byte(cfg.KeyPassphrase))
		} else {
			signer, err = ssh.ParsePrivateKey(pem)
		}
		if err != nil {
			return nil, fmt.Errorf("parse SSH key: %w", err)
		}
		auth = append(auth, ssh.PublicKeys(signer))
	}
	if cfg.Password != "" {
		if len(pem) == 0 {
			logger.Warn("using password authentication — prefer SSH key auth")
		}
		auth = append(auth, ssh.Password(cfg.Password))
	}
	if len(auth) == 0 {
		return nil, errors.New("no SSH authentication method configured")
	}

	sshTimeout := cfg.SSHTimeout
	if sshTimeout == 0 {
		sshTimeout = DefaultSSHTimeout
	}
	cmdTimeout := cfg.CommandTimeout
	if cmdTimeout == 0 {
		cmdTimeout = DefaultCommandTimeout
	}

	return &Client{
		cfg: cfg,
		sshConfig: &ssh.ClientConfig{
			User:            cfg.Username,
			Auth:            auth,
			HostKeyCallback: hostKeyCB,
			Timeout:         sshTimeout,
		},
		cmdTimeout: cmdTimeout,
		logger:     logger,
		sem:        make(chan struct{}, sessionPoolSize),
	}, nil
}

// Run executes one CLI command and returns its output. Transport failures are
// retried once on a fresh connection; RouterOS CLI errors are returned as
// *RouterError alongside the raw output.
func (c *Client) Run(ctx context.Context, command string) (string, error) {
	select {
	case c.sem <- struct{}{}:
		defer func() { <-c.sem }()
	case <-ctx.Done():
		return "", ctx.Err()
	}

	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, c.cmdTimeout)
		defer cancel()
	}

	logCmd := redactCommand(command)
	start := time.Now()
	out, conn, err := c.exec(ctx, command)
	if err != nil && isTransient(err) && ctx.Err() == nil {
		c.logger.Warn("transport error, reconnecting", "error", err)
		if conn != nil {
			// Drop only the connection that failed — a replacement another
			// goroutine already dialed stays.
			c.invalidate(conn)
		}
		out, _, err = c.exec(ctx, command)
	}
	// The audit log: every command sent and its outcome. Secret argument
	// values are redacted — the log must never hold credentials.
	c.logger.Info("command", "cmd", logCmd, "duration", time.Since(start).Round(time.Millisecond), "error", err)
	if err != nil {
		return "", fmt.Errorf("transport: %w", err)
	}
	if rerr := CheckOutput(out); rerr != nil {
		c.logger.Warn("routeros error", "cmd", logCmd, "error", rerr)
		return out, rerr
	}
	return out, nil
}

// Close shuts down the connection.
func (c *Client) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conn == nil {
		return nil
	}
	close(c.stop)
	err := c.conn.Close()
	c.conn = nil
	return err
}

// exec runs one command on the pooled connection and reports which connection
// it used, so a failure invalidates exactly that connection.
func (c *Client) exec(ctx context.Context, command string) (string, *ssh.Client, error) {
	conn, err := c.connect(ctx)
	if err != nil {
		return "", nil, err
	}
	sess, err := conn.NewSession()
	if err != nil {
		return "", conn, err
	}
	defer sess.Close()

	var stdout, stderr bytes.Buffer
	sess.Stdout = &stdout
	sess.Stderr = &stderr

	done := make(chan error, 1)
	go func() { done <- sess.Run(command) }()

	select {
	case err = <-done:
	case <-ctx.Done():
		sess.Close() // unblocks Run
		<-done
		return "", conn, ctx.Err()
	}

	out := stdout.String()
	if stderr.Len() > 0 {
		// RouterOS reports CLI errors on stdout; stderr content is included
		// so CheckOutput and callers see everything.
		out += "\n" + stderr.String()
	}
	var exitErr *ssh.ExitError
	if err != nil && !errors.As(err, &exitErr) {
		return out, conn, err // channel-level failure, potentially transient
	}
	return out, conn, nil
}

func (c *Client) connect(ctx context.Context) (*ssh.Client, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conn != nil {
		return c.conn, nil
	}

	conn, err := c.dial(ctx, c.sshConfig)
	if err != nil {
		return nil, err
	}
	c.conn = conn
	c.stop = make(chan struct{})
	go c.keepalive(c.conn, c.stop)
	c.logger.Info("connected", "router", c.cfg.Addr(), "user", c.cfg.Username)
	return c.conn, nil
}

// dial opens a fresh SSH connection with the given client config. It does not
// touch the pooled connection or start a keepalive — callers own the result.
func (c *Client) dial(ctx context.Context, cfg *ssh.ClientConfig) (*ssh.Client, error) {
	d := net.Dialer{Timeout: cfg.Timeout}
	tcp, err := d.DialContext(ctx, "tcp", c.cfg.Addr())
	if err != nil {
		return nil, err
	}
	sshConn, chans, reqs, err := ssh.NewClientConn(tcp, c.cfg.Addr(), cfg)
	if err != nil {
		tcp.Close()
		return nil, err
	}
	return ssh.NewClient(sshConn, chans, reqs), nil
}

// DialSSH opens a dedicated SSH connection to the device, separate from the
// managed exec-pool connection. The caller owns and must Close it. Used for
// side channels like SFTP that need their own connection.
func (c *Client) DialSSH(ctx context.Context) (*ssh.Client, error) {
	return c.dial(ctx, c.sshConfig)
}

// invalidate drops the connection. If old is non-nil, it only drops that
// specific connection (so a stale keepalive can't kill a fresh conn).
func (c *Client) invalidate(old *ssh.Client) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conn == nil || (old != nil && c.conn != old) {
		return
	}
	close(c.stop)
	c.conn.Close()
	c.conn = nil
}

func (c *Client) keepalive(conn *ssh.Client, stop chan struct{}) {
	t := time.NewTicker(keepaliveInterval)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
			// The probe waits for a reply, which on a dead-but-open TCP
			// connection can block until the kernel gives up — run it with
			// its own deadline so a wedged connection still gets dropped.
			// invalidate closes the conn, which unblocks the probe goroutine.
			probe := make(chan error, 1)
			go func() {
				_, _, err := conn.SendRequest("keepalive@openssh.com", true, nil)
				probe <- err
			}()
			select {
			case err := <-probe:
				if err != nil {
					c.logger.Warn("keepalive failed, dropping connection", "error", err)
					c.invalidate(conn)
					return
				}
			case <-time.After(keepaliveInterval):
				c.logger.Warn("keepalive timed out, dropping connection")
				c.invalidate(conn)
				return
			case <-stop:
				return
			}
		}
	}
}

// isTransient reports whether an error is worth one retry on a fresh
// connection. RouterOS CLI errors and context cancellation are not; broken
// channels, EOFs and network errors are.
func isTransient(err error) bool {
	if err == nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	var routerErr *RouterError
	var exitErr *ssh.ExitError
	return !errors.As(err, &routerErr) && !errors.As(err, &exitErr)
}
