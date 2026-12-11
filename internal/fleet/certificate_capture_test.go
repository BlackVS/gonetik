package fleet

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/BlackVS/gonetik/internal/certcapture"
	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/driver/routeros"
	"github.com/BlackVS/gonetik/internal/secret"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
)

func TestCertificateTargetCurrentCredentialAndPin(t *testing.T) {
	ctx := context.Background()
	st, err := sqlite.Open(filepath.Join(t.TempDir(), "fleet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	box, err := secret.New(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	credential, err := CreateCredential(ctx, st, box, "synthetic", CredentialSpec{Username: "operator", Password: "synthetic-password", KeyPEM: "synthetic-key", KeyPass: "synthetic-passphrase"})
	if err != nil {
		t.Fatal(err)
	}
	id, err := st.CreateDevice(ctx, domain.Device{Name: "synthetic", Address: "192.0.2.1", CredentialID: credential})
	if err != nil {
		t.Fatal(err)
	}
	dev, err := st.GetDevice(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	m := &Manager{Store: st, Box: box}
	r := routeros.CertificateCaptureRequest{Binding: certcapture.Binding{DeviceID: id, InstanceID: dev.InstanceID}, PinnedHostKey: "synthetic-pin"}
	if _, err := m.certificateTarget(ctx, dev, r); err != ErrCertificateTarget {
		t.Fatal("unpinned device accepted")
	}
	if err := st.PinHostKey(ctx, id, "synthetic", r.PinnedHostKey, "synthetic"); err != nil {
		t.Fatal(err)
	}
	if err := st.SetDeviceAddress(ctx, id, "192.0.2.2", 2222); err != nil {
		t.Fatal(err)
	}
	target, err := m.certificateTarget(ctx, dev, r)
	if err != nil || target.Address != "192.0.2.2" || target.Port != 2222 || target.Username != "operator" || target.Password != "synthetic-password" || string(target.KeyPEM) != "synthetic-key" || target.KeyPass != "synthetic-passphrase" || target.HostKeyCallback != nil {
		t.Fatal("current target not resolved without TOFU")
	}
	r.PinnedHostKey = "mismatch"
	if _, err := m.certificateTarget(ctx, dev, r); err != ErrCertificateTarget {
		t.Fatal("pin mismatch accepted")
	}
	r.PinnedHostKey = "synthetic-pin"
	r.Binding.InstanceID = "wrong-instance"
	if _, err := m.certificateTarget(ctx, dev, r); err != ErrCertificateTarget {
		t.Fatal("wrong instance accepted")
	}
	r.Binding.InstanceID = dev.InstanceID
	sealed, err := box.Seal([]byte(`{"password":"legacy-password"}`), secret.LegacyCredentialAAD("synthetic"))
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetCredentialCipher(ctx, credential, sealed); err != nil {
		t.Fatal(err)
	}
	target, err = m.certificateTarget(ctx, dev, r)
	if err != nil || target.Password != "legacy-password" {
		t.Fatal("legacy credential failed")
	}
	if err := st.SetCredentialCipher(ctx, credential, []byte("sensitive-invalid-ciphertext")); err != nil {
		t.Fatal(err)
	}
	if _, err := m.certificateTarget(ctx, dev, r); err != ErrCertificateTarget {
		t.Fatal("credential error was not redacted")
	}
	if err := st.DeleteDevice(ctx, id); err != nil {
		t.Fatal(err)
	}
	if _, err := m.certificateTarget(ctx, dev, r); err != ErrCertificateTarget {
		t.Fatal("deleted inventory accepted")
	}
}
