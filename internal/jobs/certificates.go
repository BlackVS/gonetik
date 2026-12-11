package jobs

import (
	"context"
	"errors"

	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/driver"
)

// InspectCertificates reads metadata under the normal device lease. It does not
// refresh facts, create artifacts, start jobs or send notifications.
func (e *Engine) InspectCertificates(ctx context.Context, dev domain.Device) (driver.CertificateInventory, error) {
	result := driver.CertificateInventory{State: "unknown", Certificates: []driver.Certificate{}}
	ctx, release, err := e.claimDeviceForOp(ctx, dev.ID)
	if err != nil {
		return result, driver.ErrCertificateUnknown
	}
	defer release()
	s, err := e.Dialer.Dial(ctx, dev)
	if err != nil {
		return result, driver.ErrCertificateUnknown
	}
	defer s.Close()
	reader, ok := s.(driver.CertificateInspector)
	if !ok {
		result.State = "unsupported"
		return result, driver.ErrCertificateUnsupported
	}
	items, err := reader.Certificates(ctx)
	if err != nil {
		switch {
		case errors.Is(err, driver.ErrCertificateInaccessible):
			result.State = "inaccessible"
			return result, driver.ErrCertificateInaccessible
		case errors.Is(err, driver.ErrCertificateUnsupported):
			result.State = "unsupported"
			return result, driver.ErrCertificateUnsupported
		}
		return result, driver.ErrCertificateUnknown
	}
	result.State = "present"
	if len(items) == 0 {
		result.State = "empty"
	} else {
		result.Certificates = items
	}
	return result, nil
}
