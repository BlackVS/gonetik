package capability

import (
	"errors"
	"reflect"
	"testing"
)

func TestCompositionRejectsIncompleteModules(t *testing.T) {
	for _, ids := range [][]ID{{"future"}, {S3, S3}, {HardwareFactor}, {ReportSchedule, Email}, {Firewall}, {WireGuard}} {
		got, err := Compose(ids...)
		if err == nil || len(got.IDs()) != 0 {
			t.Fatalf("accepted incomplete composition %v", ids)
		}
	}
}

func TestLocalSetIsImmutableAndDeterministic(t *testing.T) {
	a, err := Compose(Email, PDF, ReportSchedule)
	if err != nil {
		t.Fatal(err)
	}
	b, err := Compose(ReportSchedule, PDF, Email)
	if err != nil || a.Digest() != b.Digest() {
		t.Fatal("registration order changed the identity", err)
	}
	ids := a.IDs()
	ids[0] = S3
	if a.Has(S3) || reflect.DeepEqual(ids, a.IDs()) {
		t.Fatal("presentation mutated the local capabilities")
	}
	copy := a
	copy.bits = 0
	if !a.Has(Email) {
		t.Fatal("copy mutated the original")
	}
}

func TestUnavailableCarriesActionableMachineReadableReason(t *testing.T) {
	var community Set
	var reason *Unavailable
	if !errors.As(community.Require(S3), &reason) || reason.Code != "capability_unavailable" || reason.Capability != S3 || reason.RequiredEdition != "pro" || reason.Message == "" {
		t.Fatal("missing capability explanation", reason)
	}
	if errors.As(community.Require("not-an-operation"), &reason) {
		t.Fatal("unknown capability misreported as a paid operation")
	}
	home, err := Compose(Passkey, HardwareFactor, Email, Telegram, Changes, Firewall, WireGuard)
	if err != nil {
		t.Fatal(err)
	}
	if home.Require(Passkey) != nil || home.Require(HardwareFactor) != nil {
		t.Fatal("Home must include both credential profiles")
	}
}
