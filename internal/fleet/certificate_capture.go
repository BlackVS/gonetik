package fleet

import (
	"context"
	"errors"

	"github.com/BlackVS/gonetik/internal/certcapture"
	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/driver"
	"github.com/BlackVS/gonetik/internal/driver/routeros"
)

var ErrCertificateTarget = errors.New("certificate capture target is unavailable")

// CaptureCertificate resolves current inventory and credentials without TOFU.
// The caller retains the device lease; the driver rechecks it through journal.
func (m *Manager) CaptureCertificate(ctx context.Context, dev domain.Device, request routeros.CertificateCaptureRequest, journal certcapture.Journal) (routeros.CertificateCaptureResult, error) {
	target, err := m.certificateTarget(ctx, dev, request)
	if err != nil || journal == nil {
		return routeros.CertificateCaptureResult{}, ErrCertificateTarget
	}
	return routeros.CaptureCertificate(ctx, target, request, journal)
}

func (m *Manager) certificateTarget(ctx context.Context, dev domain.Device, request routeros.CertificateCaptureRequest) (driver.Target, error) {
	if m == nil || m.Store == nil || m.Box == nil || dev.ID != request.Binding.DeviceID || dev.InstanceID != request.Binding.InstanceID {
		return driver.Target{}, ErrCertificateTarget
	}
	current, err := m.Store.GetDevice(ctx, dev.ID)
	if err != nil || current.InstanceID != request.Binding.InstanceID || current.Driver != "routeros" || current.CredentialID == 0 {
		return driver.Target{}, ErrCertificateTarget
	}
	pin, err := m.Store.KnownHostKey(ctx, current.ID)
	if err != nil || pin == "" || pin != request.PinnedHostKey {
		return driver.Target{}, ErrCertificateTarget
	}
	cs, username, err := m.credential(ctx, current)
	if err != nil {
		return driver.Target{}, ErrCertificateTarget
	}
	return driver.Target{Address: current.Address, Port: current.Port, Username: username, Password: cs.Password, KeyPEM: []byte(cs.KeyPEM), KeyPass: cs.KeyPass}, nil
}
