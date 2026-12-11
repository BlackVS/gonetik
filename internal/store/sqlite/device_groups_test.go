package sqlite

import (
	"context"
	"fmt"
	"testing"

	"github.com/BlackVS/gonetik/internal/domain"
)

func TestDeviceGroupsAtomic(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	a, err := s.CreateGroup(ctx, "A", false)
	if err != nil {
		t.Fatal(err)
	}
	b, err := s.CreateGroup(ctx, "B", false)
	if err != nil {
		t.Fatal(err)
	}
	cred := &DeviceCredential{Name: "new", Username: "backup", Seal: func(id int64) ([]byte, error) { return []byte("sealed"), nil }}
	for _, groups := range [][]int64{{a, 999999}, {a, -1}} {
		if _, _, err := s.RegisterDevice(ctx, domain.Device{Name: "router", Address: "192.0.2.1"}, groups, cred); err == nil {
			t.Fatal("invalid group accepted")
		}
		devices, _ := s.ListDevices(ctx)
		credentials, _ := s.ListCredentials(ctx)
		if len(devices) != 0 || len(credentials) != 0 {
			t.Fatal("failed registration left partial state")
		}
	}
	cred.Seal = func(int64) ([]byte, error) { return nil, fmt.Errorf("seal failed") }
	if _, _, err := s.RegisterDevice(ctx, domain.Device{Name: "router", Address: "192.0.2.1"}, []int64{a}, cred); err == nil {
		t.Fatal("sealing failure ignored")
	}
	credentials, _ := s.ListCredentials(ctx)
	if len(credentials) != 0 {
		t.Fatal("failed seal left credential")
	}
	cred.Seal = func(int64) ([]byte, error) { return []byte("sealed"), nil }
	id, credentialID, err := s.RegisterDevice(ctx, domain.Device{Name: "router", Address: "192.0.2.1", Tags: []string{"home"}}, []int64{a, a, b}, cred)
	if err != nil || credentialID == 0 {
		t.Fatalf("register: %v", err)
	}
	check := func(want ...int64) {
		t.Helper()
		got, err := s.DeviceGroupIDs(ctx, id)
		if err != nil || len(got) != len(want) {
			t.Fatalf("memberships: %v %v", got, err)
		}
		for _, g := range want {
			if !got[g] {
				t.Fatalf("missing %d", g)
			}
		}
	}
	cred.Name = "duplicate-attempt"
	if _, _, err := s.RegisterDevice(ctx, domain.Device{Name: "router", Address: "192.0.2.2"}, []int64{a}, cred); err == nil {
		t.Fatal("duplicate device accepted")
	}
	credentials, _ = s.ListCredentials(ctx)
	if len(credentials) != 1 {
		t.Fatal("duplicate device attempt left credential")
	}
	check(a, b)
	if err := s.SetDeviceGroups(ctx, id, []int64{a, 999999}); err == nil {
		t.Fatal("invalid replacement accepted")
	}
	check(a, b)
	if err := s.SetDeviceGroups(ctx, id, []int64{b, b}); err != nil {
		t.Fatal(err)
	}
	check(b)
	if err := s.SetDeviceGroups(ctx, id, nil); err != nil {
		t.Fatal(err)
	}
	check()
	dev, err := s.GetDevice(ctx, id)
	if err != nil || dev.Address != "192.0.2.1" || dev.CredentialID != credentialID || len(dev.Tags) != 1 || dev.Tags[0] != "home" {
		t.Fatal("membership save altered device")
	}
	if err := s.SetDeviceGroups(ctx, 999999, nil); err == nil {
		t.Fatal("missing device accepted")
	}
	// A group removed after rendering must reject the complete registration.
	if err := s.DeleteGroup(ctx, a); err != nil {
		t.Fatal(err)
	}
	cred.Name = "another"
	if _, _, err := s.RegisterDevice(ctx, domain.Device{Name: "another", Address: "192.0.2.2"}, []int64{a}, cred); err == nil {
		t.Fatal("deleted group accepted")
	}
	credentials, _ = s.ListCredentials(ctx)
	if len(credentials) != 1 {
		t.Fatal("deleted-group attempt left credential")
	}
}
