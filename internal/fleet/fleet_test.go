package fleet

import (
	"context"
	"errors"
	"log/slog"
	"path/filepath"
	"testing"

	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/driver"
	"github.com/BlackVS/gonetik/internal/secret"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
)

// errStopDial marks the point where the fake driver was reached — by then
// the credential has already been decrypted into the Target.
var errStopDial = errors.New("stop: credential reached the driver")

// captureDriver records the Target it was dialed with and stops.
type captureDriver struct{ target driver.Target }

func (d *captureDriver) Name() string                    { return "fleettest" }
func (d *captureDriver) Capabilities() driver.Capability { return 0 }
func (d *captureDriver) Dial(_ context.Context, t driver.Target) (driver.Session, error) {
	d.target = t
	return nil, errStopDial
}

// TestDialMigratesLegacyAADCredential is a regression test for the AAD scheme
// change (name-bound -> row-id-bound): a credential sealed by the previous
// build must still decrypt on Dial, and be re-sealed under the current AAD in
// the process, so an existing install keeps working across the upgrade.
func TestDialMigratesLegacyAADCredential(t *testing.T) {
	ctx := context.Background()
	st, err := sqlite.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	box, err := secret.New(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	drv := &captureDriver{}
	driver.Register(drv)

	credID, err := st.CreateCredential(ctx, "lab", "admin", []byte{})
	if err != nil {
		t.Fatal(err)
	}
	// Seal the way the previous build did: bound to the credential NAME.
	sealed, err := box.Seal([]byte(`{"password":"s3cret"}`), secret.LegacyCredentialAAD("lab"))
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetCredentialCipher(ctx, credID, sealed); err != nil {
		t.Fatal(err)
	}
	devID, err := st.CreateDevice(ctx, domain.Device{
		Name: "r1", Address: "10.0.0.1", Driver: "fleettest", CredentialID: credID,
	})
	if err != nil {
		t.Fatal(err)
	}
	dev, _ := st.GetDevice(ctx, devID)

	m := &Manager{Store: st, Box: box, Logger: slog.New(slog.DiscardHandler)}
	if _, err := m.Dial(ctx, dev); !errors.Is(err, errStopDial) {
		t.Fatalf("legacy-sealed credential did not decrypt: %v", err)
	}
	if drv.target.Password != "s3cret" {
		t.Fatalf("driver got password %q", drv.target.Password)
	}

	// The row must now be re-sealed under the current id-bound AAD.
	_, _, sealedNow, err := st.CredentialCipher(ctx, credID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := box.Open(sealedNow, secret.CredentialAAD(credID)); err != nil {
		t.Fatalf("credential was not migrated to the id-bound AAD: %v", err)
	}

	// And a second dial takes the fast path (still works).
	drv.target = driver.Target{}
	if _, err := m.Dial(ctx, dev); !errors.Is(err, errStopDial) {
		t.Fatalf("second dial failed: %v", err)
	}
	if drv.target.Password != "s3cret" {
		t.Fatalf("second dial got password %q", drv.target.Password)
	}
}
