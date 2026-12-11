package rosclient

import (
	"net"
	"strconv"
	"time"

	"golang.org/x/crypto/ssh"
)

// Defaults applied by New when the corresponding Config field is zero.
const (
	DefaultPort           = 22
	DefaultSSHTimeout     = 10 * time.Second
	DefaultCommandTimeout = 30 * time.Second
)

// Config holds the connection settings for one RouterOS device. Callers own
// how these values are sourced (environment, database, config file).
type Config struct {
	Host     string
	Port     int // 0 -> DefaultPort
	Username string

	// Authentication: key material is preferred; Password is the fallback.
	// KeyPEM takes precedence over KeyFile when both are set.
	Password      string
	KeyFile       string
	KeyPEM        []byte
	KeyPassphrase string

	// Host-key verification, checked in order: HostKeyCallback (a fully
	// custom policy, e.g. database-backed TOFU), HostKey (one pinned key),
	// KnownHostsFile, HostKeyInsecure (labs only). One must be set.
	HostKeyCallback ssh.HostKeyCallback
	HostKey         string // authorized_keys or known_hosts/ssh-keyscan format
	KnownHostsFile  string
	HostKeyInsecure bool

	SSHTimeout     time.Duration // 0 -> DefaultSSHTimeout
	CommandTimeout time.Duration // 0 -> DefaultCommandTimeout
}

// Addr returns the host:port dial address (IPv6 literals get bracketed).
func (c Config) Addr() string {
	port := c.Port
	if port == 0 {
		port = DefaultPort
	}
	return net.JoinHostPort(c.Host, strconv.Itoa(port))
}
