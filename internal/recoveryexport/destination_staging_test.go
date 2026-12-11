package recoveryexport

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestPreparedDestinationStaging(t *testing.T) {
	base := seed(t)
	for _, mode := range []string{"success", "cancel", "reservation", "disk-full", "existing-partial", "destination-race"} {
		t.Run(mode, func(t *testing.T) {
			f := clone(t, base)
			limits := fixtureCaptureLimits()
			if mode == "reservation" {
				limits.Workspace.OutputBytes = 64
			}
			selection := Selection{DeviceIDs: []int64{1}, Kinds: []Kind{Plain, Binary}}
			prepared, err := prepareSource(context.Background(), f.dir, CertificateSelection{Ordinary: &selection}, limits)
			require(t, err)
			defer prepared.Close()
			identity := archiveIdentity(t)
			options := archiveOptions(t, identity)
			options.DestinationStaging = true
			partial := options.OutputPath + ".partial"
			if mode == "existing-partial" {
				require(t, os.WriteFile(partial, []byte("preserve existing owner"), 0600))
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			ops := defaultArchiveOps()
			create := ops.create
			ops.create = func(path string) (archiveFile, error) {
				if path != partial {
					t.Fatal("ciphertext staging is outside the destination mount")
				}
				file, err := create(path)
				if err != nil {
					return nil, err
				}
				return &interruptedArchiveFile{archiveFile: file, mode: mode, cancel: cancel}, nil
			}
			ops.link = func(source, dest string) error {
				if filepath.Dir(source) != filepath.Dir(dest) {
					return errors.New("simulated separate mount boundary")
				}
				if mode == "destination-race" {
					require(t, os.WriteFile(dest, []byte("preserve raced destination"), 0600))
				}
				return os.Link(source, dest)
			}
			result, err := prepared.archiveWriter().writeArchive(ctx, selection, options, ops)
			if mode == "success" {
				require(t, err)
				if result.CiphertextBytes > limits.Workspace.OutputBytes {
					t.Fatal("output reservation exceeded")
				}
				unpackArchive(t, options.OutputPath, identity)
			} else if err == nil || result.Path != "" {
				t.Fatal("failed attempt published an archive")
			}
			if mode == "existing-partial" {
				body, err := os.ReadFile(partial)
				require(t, err)
				if string(body) != "preserve existing owner" {
					t.Fatal("existing partial changed")
				}
			} else if _, err := os.Lstat(partial); !os.IsNotExist(err) {
				t.Fatal("owned partial survived normal return", err)
			}
			if mode == "destination-race" {
				body, err := os.ReadFile(options.OutputPath)
				require(t, err)
				if string(body) != "preserve raced destination" {
					t.Fatal("destination overwritten")
				}
			} else if mode != "success" {
				if _, err := os.Lstat(options.OutputPath); !os.IsNotExist(err) {
					t.Fatal("incomplete archive became visible", err)
				}
			}
			require(t, prepared.Close())
			assertCaptureReleased(t, f.dir)
		})
	}
}
