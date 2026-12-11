package recoveryexport

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/BlackVS/gonetik/internal/certcontainer"
)

func TestPreparedTextValidationAndCancellation(t *testing.T) {
	base := seed(t)
	for _, mode := range []string{"valid-sensitive", "decoded-limit", "total-limit", "spool-corrupt", "cancel"} {
		t.Run(mode, func(t *testing.T) {
			f := clone(t, base)
			l := fixtureCaptureLimits()
			if mode == "decoded-limit" {
				l.Payload.TextBytes = 1
			}
			if mode == "total-limit" {
				l.Payload.TotalBytes = int64(len(plainData))
			}
			s := Selection{DeviceIDs: []int64{1}, Kinds: []Kind{Sensitive, Plain}}
			p, err := prepareSource(context.Background(), f.dir, CertificateSelection{Ordinary: &s}, l)
			require(t, err)
			defer p.Close()
			if mode == "spool-corrupt" {
				files, err := filepath.Glob(filepath.Join(f.dir, ".gonetik-captures-v1", "capture-*", p.ordinary[0].token))
				require(t, err)
				if len(files) != 1 {
					t.Fatal("spool missing")
				}
				b, err := os.ReadFile(files[0])
				require(t, err)
				b[len(b)-1] ^= 1
				require(t, os.WriteFile(files[0], b, 0600))
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			calls := 0
			_, err = p.Read(ctx, s, func(c Content) error {
				calls++
				if c.Kind == Sensitive && string(c.Data) != hidden {
					t.Fatal("sensitive bytes changed")
				}
				if mode == "cancel" {
					cancel()
				}
				return nil
			})
			if mode == "valid-sensitive" {
				require(t, err)
				if calls != 2 {
					t.Fatal("missing streams")
				}
			} else if err == nil {
				t.Fatal("invalid read succeeded")
			}
			if mode == "cancel" && !errors.Is(err, context.Canceled) {
				t.Fatal("cancellation lost", err)
			}
			require(t, p.Close())
			assertCaptureReleased(t, f.dir)
		})
	}
}

func TestPreparedCertificateValidation(t *testing.T) {
	base := seedCertificates(t)
	for _, mode := range []string{"changed-selection", "sealed-password", "checksum", "limit", "valid"} {
		t.Run(mode, func(t *testing.T) {
			f := clone(t, base)
			s := CertificateSelection{OperationIDs: []string{privateOperation}}
			p, err := prepareSource(context.Background(), f.dir, s, fixtureCaptureLimits())
			require(t, err)
			defer p.Close()
			limit := int64(certcontainer.MaxBytes)
			switch mode {
			case "changed-selection":
				s.OperationIDs = []string{publicOperation}
			case "sealed-password":
				p.certificates[0].sealed[0] ^= 1
			case "checksum":
				p.certificates[0].artifact.Report.SHA256[0] ^= 1
			case "limit":
				limit = 1
			}
			calls := 0
			_, err = p.ReadCertificates(context.Background(), s, limit, nil, func(CertificateContent) error { calls++; return nil })
			if mode == "valid" {
				require(t, err)
				if calls != 1 {
					t.Fatal("certificate missing")
				}
			} else if err == nil || calls != 0 {
				t.Fatal("invalid certificate reached visitor")
			}
			require(t, p.Close())
			assertCaptureReleased(t, f.dir)
		})
	}
}
