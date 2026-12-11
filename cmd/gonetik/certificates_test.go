package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/BlackVS/gonetik/internal/driver"
)

func TestCertificateInspectionCommand(t *testing.T) {
	for _, state := range []string{"present", "empty", "unsupported", "inaccessible", "unknown"} {
		t.Run(state, func(t *testing.T) {
			wantErr := error(nil)
			if state == "unsupported" || state == "inaccessible" || state == "unknown" {
				wantErr = driver.ErrCertificateUnknown
			}
			cmd := certificateInspectionCmd(func(_ context.Context, name string) (driver.CertificateInventory, error) {
				if name != "r1" {
					t.Fatal("device not forwarded")
				}
				return driver.CertificateInventory{State: state, Certificates: []driver.Certificate{}}, wantErr
			})
			var out bytes.Buffer
			cmd.SilenceUsage, cmd.SilenceErrors = true, true
			cmd.SetOut(&out)
			cmd.SetArgs([]string{"r1"})
			err := cmd.Execute()
			if !errors.Is(err, wantErr) {
				t.Fatal(err)
			}
			var got driver.CertificateInventory
			if json.Unmarshal(out.Bytes(), &got) != nil || got.State != state || got.Certificates == nil {
				t.Fatal("invalid or ambiguous JSON")
			}
		})
	}
	for _, args := range [][]string{nil, {"one", "two"}} {
		cmd := certificateInspectionCmd(func(context.Context, string) (driver.CertificateInventory, error) {
			t.Fatal("invalid args invoked reader")
			return driver.CertificateInventory{}, nil
		})
		cmd.SetArgs(args)
		cmd.SetOut(&bytes.Buffer{})
		cmd.SetErr(&bytes.Buffer{})
		if cmd.Execute() == nil {
			t.Fatal("invalid arguments accepted")
		}
	}
}
