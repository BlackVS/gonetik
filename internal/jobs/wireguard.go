package jobs

import (
	"context"
	"github.com/BlackVS/gonetik/internal/capability"
	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/driver"
	"github.com/BlackVS/gonetik/internal/secret"
	"github.com/BlackVS/gonetik/internal/wireguardops"
)

type WGAnalysis = wireguardops.WGAnalysis
type WGEnrollResult = wireguardops.WGEnrollResult
type WGEnrollOptions = wireguardops.WGEnrollOptions

func (e *Engine) WireGuardRuntime() wireguardops.Runtime {
	return wireguardops.Runtime{Store: e.Store, Dial: func(ctx context.Context, dev domain.Device) (driver.Session, error) { return e.Dialer.Dial(ctx, dev) },
		Box: func() *secret.Box { return e.Box }, ClaimDevice: e.claimDeviceForOp, SetDeviceStatus: e.setDeviceStatus, Unreachable: ErrDeviceUnreachable}
}
func (e *Engine) AnalyzeWireGuard(ctx context.Context, dev domain.Device) ([]WGAnalysis, error) {
	if e.WireGuard == nil {
		return nil, (capability.Set{}).Require(capability.WireGuard)
	}
	return e.WireGuard.AnalyzeWireGuard(ctx, dev)
}
func (e *Engine) EnrollWireGuardClient(ctx context.Context, dev domain.Device, opts WGEnrollOptions) (WGEnrollResult, error) {
	if e.WireGuard == nil {
		return WGEnrollResult{}, (capability.Set{}).Require(capability.WireGuard)
	}
	return e.WireGuard.EnrollWireGuardClient(ctx, dev, opts)
}
func (e *Engine) RemoveWireGuardPeer(ctx context.Context, dev domain.Device, iface, name string) error {
	if e.WireGuard == nil {
		return (capability.Set{}).Require(capability.WireGuard)
	}
	return e.WireGuard.RemoveWireGuardPeer(ctx, dev, iface, name)
}
func (e *Engine) SetWireGuardPeerDisabled(ctx context.Context, dev domain.Device, iface, name string, disabled bool) error {
	if e.WireGuard == nil {
		return (capability.Set{}).Require(capability.WireGuard)
	}
	return e.WireGuard.SetWireGuardPeerDisabled(ctx, dev, iface, name, disabled)
}

const clientCommentPrefix = wireguardops.ClientCommentPrefix
