// Package wireguardops defines the optional WireGuard application boundary.
package wireguardops

import (
	"context"
	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/driver"
	"github.com/BlackVS/gonetik/internal/secret"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
)

type WGAnalysis struct {
	Interface    string
	ServerPubKey string
	ListenPort   int
	AddressCIDR  string
	Running      bool
	PeerCount    int
	FreeAddrs    int
	NextClientIP string // suggested next free client address (/32), "" if none
	AllowedIPs   string // suggested client AllowedIPs (full tunnel by default)
	Note         string
}

type WGEnrollResult struct {
	PeerID        int64
	Interface     string
	ClientName    string
	ClientAddress string
	ClientPubKey  string
	ServerPubKey  string
	Config        string // the client .conf (contains the client private key)
}

type WGEnrollOptions struct {
	Interface     string // required
	Name          string // required, unique per interface
	Endpoint      string // required, public host:port
	ClientAddress string // optional; auto-allocated if empty
	AllowedIPs    string // optional; default 0.0.0.0/0
	DNS           string // optional
	Keepalive     int    // optional; default 25
	RetainKey     bool   // keep the client private key (encrypted) to re-issue the config later
}
type Service interface {
	AnalyzeWireGuard(context.Context, domain.Device) ([]WGAnalysis, error)
	EnrollWireGuardClient(context.Context, domain.Device, WGEnrollOptions) (WGEnrollResult, error)
	RemoveWireGuardPeer(context.Context, domain.Device, string, string) error
	SetWireGuardPeerDisabled(context.Context, domain.Device, string, string, bool) error
}

// Runtime reuses core device coordination and sealed-state ownership.
type Runtime struct {
	Store           *sqlite.Store
	Dial            func(context.Context, domain.Device) (driver.Session, error)
	Box             func() *secret.Box
	ClaimDevice     func(context.Context, int64) (context.Context, func(), error)
	SetDeviceStatus func(context.Context, int64, domain.DeviceStatus)
	Unreachable     error
}

// ClientCommentPrefix is part of the associated data for retained peer secrets.
const ClientCommentPrefix = "gonetik:wg-client:"
