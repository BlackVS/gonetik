package jobs

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/driver"
)

type certificateSession struct {
	fakeSession
	items  []driver.Certificate
	err    error
	closed bool
}

func (s *certificateSession) Certificates(context.Context) ([]driver.Certificate, error) {
	return s.items, s.err
}
func (s *certificateSession) Close() error { s.closed = true; return nil }

func TestInspectCertificates(t *testing.T) {
	for _, tc := range []struct {
		state string
		items []driver.Certificate
		err   error
	}{
		{"present", []driver.Certificate{{ID: "*1", Name: "public"}}, nil}, {"empty", nil, nil},
		{"inaccessible", nil, driver.ErrCertificateInaccessible}, {"unsupported", nil, driver.ErrCertificateUnsupported}, {"unknown", []driver.Certificate{{Name: "partial"}}, fmt.Errorf("PRIVATE-SENTINEL")},
	} {
		t.Run(tc.state, func(t *testing.T) {
			s := &certificateSession{items: tc.items, err: tc.err}
			n := &captureNotify{}
			e, st := testEngine(t, &fakeDialer{session: s}, n)
			id, err := st.CreateDevice(context.Background(), domain.Device{Name: "r1", Address: "unused"})
			if err != nil {
				t.Fatal(err)
			}
			dev, _ := st.GetDevice(context.Background(), id)
			got, err := e.InspectCertificates(context.Background(), dev)
			if got.State != tc.state || !s.closed || len(n.events) != 0 {
				t.Fatalf("wrong state or side effects: %+v", got)
			}
			if tc.err != nil && (err == nil || len(got.Certificates) != 0 || err.Error() == "PRIVATE-SENTINEL") {
				t.Fatal("failure presented as a result or exposed")
			}
			if tc.err == nil && err != nil {
				t.Fatal(err)
			}
			_, release, err := e.claimDeviceForOp(context.Background(), id)
			if err != nil {
				t.Fatal(err)
			}
			release()
		})
	}
	e, st := testEngine(t, &fakeDialer{session: &fakeSession{}}, &captureNotify{})
	id, _ := st.CreateDevice(context.Background(), domain.Device{Name: "r2", Address: "unused"})
	dev, _ := st.GetDevice(context.Background(), id)
	got, err := e.InspectCertificates(context.Background(), dev)
	if got.State != "unsupported" || !errors.Is(err, driver.ErrCertificateUnsupported) {
		t.Fatal("missing capability inferred empty")
	}
}
