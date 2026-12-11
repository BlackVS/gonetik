package driver

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
)

type stubDriver struct {
	name string
	caps Capability
}

func (d stubDriver) Name() string             { return d.name }
func (d stubDriver) Capabilities() Capability { return d.caps }
func (d stubDriver) Dial(context.Context, Target) (Session, error) {
	return nil, errors.New("stub driver cannot dial")
}

func TestRegisterAndGet(t *testing.T) {
	d := stubDriver{name: "stub-register", caps: CapConfigExport}
	Register(d)
	got, err := Get(d.name)
	if err != nil {
		t.Fatal(err)
	}
	if got.Name() != d.name || !got.Capabilities().Has(CapConfigExport) {
		t.Fatalf("Get returned %q with caps %b", got.Name(), got.Capabilities())
	}
	if !slices.Contains(Names(), d.name) {
		t.Fatalf("Names() = %v; missing %q", Names(), d.name)
	}
}

// TestGetUnknownDriver pins the error a device row with a bogus driver name
// produces — callers surface it verbatim, so it must say what's wrong.
func TestGetUnknownDriver(t *testing.T) {
	_, err := Get("no-such-vendor")
	if err == nil || !strings.Contains(err.Error(), "not registered") {
		t.Fatalf("err = %v; want a not-registered error", err)
	}
}

// TestRegisterDuplicatePanics: a duplicate registration is always a
// programming error (two init()s claiming one name) and must fail loudly at
// startup, not shadow one driver with another.
func TestRegisterDuplicatePanics(t *testing.T) {
	d := stubDriver{name: "stub-duplicate"}
	Register(d)
	defer func() {
		if recover() == nil {
			t.Fatal("second Register of the same name did not panic")
		}
	}()
	Register(d)
}

func TestCapabilityHas(t *testing.T) {
	caps := CapConfigExport | CapBinaryBackup | CapSafeMode
	if !caps.Has(CapConfigExport) || !caps.Has(CapBinaryBackup|CapSafeMode) {
		t.Fatal("Has must report present bits, individually and combined")
	}
	if caps.Has(CapWireGuard) || caps.Has(CapConfigExport|CapWireGuard) {
		t.Fatal("Has must require ALL wanted bits, not any")
	}
}
