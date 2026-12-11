// Package rossftp transfers files to and from a RouterOS device over SFTP.
// RouterOS exposes its /file store as the SFTP root, so a backup saved as
// name=foo (foo.backup) is fetched with Pull("foo.backup", …). SFTP rides a
// dedicated SSH connection, independent of rosclient's exec pool.
package rossftp

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"

	"github.com/pkg/sftp"

	"github.com/BlackVS/gonetik/deps/gotik-core/rosclient"
)

// Client is an SFTP session to one RouterOS device. Close it when done — it
// owns its own SSH connection.
type Client struct {
	sc   *sftp.Client
	conn io.Closer
}

// Dial opens an SFTP session over a fresh SSH connection built from the same
// target and auth as the rosclient.Client.
func Dial(ctx context.Context, c *rosclient.Client) (*Client, error) {
	conn, err := c.DialSSH(ctx)
	if err != nil {
		return nil, fmt.Errorf("sftp dial: %w", err)
	}
	sc, err := sftp.NewClient(conn)
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("sftp subsystem: %w", err)
	}
	return &Client{sc: sc, conn: conn}, nil
}

// Close tears down the SFTP session and its SSH connection.
func (c *Client) Close() error {
	err := c.sc.Close()
	if cerr := c.conn.Close(); err == nil {
		err = cerr
	}
	return err
}

// Pull streams a remote file to w and returns its sha256 and byte count.
func (c *Client) Pull(remote string, w io.Writer) (sha256hex string, n int64, err error) {
	f, err := c.sc.Open(remote)
	if err != nil {
		return "", 0, fmt.Errorf("open %s: %w", remote, err)
	}
	defer f.Close()
	h := sha256.New()
	n, err = f.WriteTo(io.MultiWriter(w, h))
	if err != nil {
		return "", 0, fmt.Errorf("read %s: %w", remote, err)
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

// Push streams r into a remote file, returning its sha256 and byte count.
func (c *Client) Push(remote string, r io.Reader) (sha256hex string, n int64, err error) {
	f, err := c.sc.Create(remote)
	if err != nil {
		return "", 0, fmt.Errorf("create %s: %w", remote, err)
	}
	h := sha256.New()
	n, err = f.ReadFrom(io.TeeReader(r, h))
	if err != nil {
		f.Close()
		return "", 0, fmt.Errorf("write %s: %w", remote, err)
	}
	if err := f.Close(); err != nil {
		return "", 0, fmt.Errorf("close %s: %w", remote, err)
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

// Remove deletes a remote file.
func (c *Client) Remove(remote string) error { return c.sc.Remove(remote) }
