package rosclient

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"regexp"
	"sync"

	"golang.org/x/crypto/ssh"
)

// ansiRE strips ANSI escape sequences the RouterOS console may emit even
// with colors disabled.
var ansiRE = regexp.MustCompile(`\x1b\[[0-9;?]*[A-Za-z]|\x1b[()][A-Z0-9]`)

// PTY is a dedicated interactive shell session used only by the safe-mode
// manager. It rides its own SSH connection so its
// lifetime — which RouterOS ties to the safe-mode undo buffer — is
// independent of the exec-session pool, and logs in with the console
// suffix "+cet800w" (no colors, dumb terminal, 800 columns: no wrapping).
type PTY struct {
	conn *ssh.Client
	sess *ssh.Session
	in   io.WriteCloser

	mu     sync.Mutex
	buf    bytes.Buffer // unconsumed, ANSI-unstripped output
	notify chan struct{}
	closed bool
	err    error // reader exit cause (io.EOF on clean close)
}

// NewPTY dials a fresh connection and opens an interactive shell.
func (c *Client) NewPTY(ctx context.Context) (*PTY, error) {
	cfg := *c.sshConfig
	cfg.User = c.cfg.Username + "+cet800w"

	conn, err := c.dial(ctx, &cfg)
	if err != nil {
		return nil, fmt.Errorf("pty dial: %w", err)
	}

	sess, err := conn.NewSession()
	if err != nil {
		conn.Close()
		return nil, err
	}
	// ECHO off: RouterOS still prints its own prompt/results, we just avoid
	// the tty echoing our keystrokes back on top of them.
	modes := ssh.TerminalModes{ssh.ECHO: 0, ssh.TTY_OP_ISPEED: 115200, ssh.TTY_OP_OSPEED: 115200}
	if err := sess.RequestPty("dumb", 24, 800, modes); err != nil {
		sess.Close()
		conn.Close()
		return nil, fmt.Errorf("request pty: %w", err)
	}
	stdout, err := sess.StdoutPipe()
	if err != nil {
		sess.Close()
		conn.Close()
		return nil, err
	}
	stdin, err := sess.StdinPipe()
	if err != nil {
		sess.Close()
		conn.Close()
		return nil, err
	}
	if err := sess.Shell(); err != nil {
		sess.Close()
		conn.Close()
		return nil, err
	}

	p := &PTY{conn: conn, sess: sess, in: stdin, notify: make(chan struct{}, 1)}
	go p.reader(stdout)
	return p, nil
}

func (p *PTY) reader(r io.Reader) {
	chunk := make([]byte, 4096)
	for {
		n, err := r.Read(chunk)
		p.mu.Lock()
		if n > 0 {
			p.buf.Write(chunk[:n])
		}
		if err != nil {
			p.closed = true
			p.err = err
		}
		p.mu.Unlock()
		select {
		case p.notify <- struct{}{}:
		default:
		}
		if err != nil {
			return
		}
	}
}

// Send writes raw bytes to the terminal (control characters included).
func (p *PTY) Send(s string) error {
	_, err := io.WriteString(p.in, s)
	return err
}

// SendLine writes a command line followed by carriage return.
func (p *PTY) SendLine(s string) error { return p.Send(s + "\r") }

// Expect blocks until the ANSI-stripped unconsumed output matches re, then
// consumes and returns it (stripped). A closed session or ctx expiry is an
// error — except that a session closing *is* the expected outcome of
// Ctrl+D rollback, which callers detect via ExpectClose.
func (p *PTY) Expect(ctx context.Context, re *regexp.Regexp) (string, error) {
	for {
		p.mu.Lock()
		stripped := ansiRE.ReplaceAllString(p.buf.String(), "")
		if loc := re.FindStringIndex(stripped); loc != nil {
			// Consume everything: matches are anchored at the tail (prompts),
			// partial keeps would desynchronize the stripped/raw offsets.
			p.buf.Reset()
			p.mu.Unlock()
			return stripped[:loc[1]], nil
		}
		closed, cause := p.closed, p.err
		p.mu.Unlock()
		if closed {
			return stripped, fmt.Errorf("pty session closed: %v", cause)
		}
		select {
		case <-p.notify:
		case <-ctx.Done():
			tail := stripped
			if len(tail) > 200 {
				tail = "…" + tail[len(tail)-200:]
			}
			return stripped, fmt.Errorf("pty expect timeout (output tail: %q): %w", tail, ctx.Err())
		}
	}
}

// ExpectClose blocks until the session ends (e.g. after Ctrl+D) and returns
// the remaining output.
func (p *PTY) ExpectClose(ctx context.Context) (string, error) {
	for {
		p.mu.Lock()
		closed := p.closed
		out := ansiRE.ReplaceAllString(p.buf.String(), "")
		if closed {
			p.buf.Reset()
		}
		p.mu.Unlock()
		if closed {
			return out, nil
		}
		select {
		case <-p.notify:
		case <-ctx.Done():
			return out, fmt.Errorf("pty close timeout: %w", ctx.Err())
		}
	}
}

// Alive reports whether the session is still open.
func (p *PTY) Alive() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return !p.closed
}

// Close tears the session and its connection down.
func (p *PTY) Close() error {
	p.sess.Close()
	err := p.conn.Close()
	p.mu.Lock()
	p.closed = true
	p.mu.Unlock()
	return err
}
