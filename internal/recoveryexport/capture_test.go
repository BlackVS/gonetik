package recoveryexport

import (
	"context"
	"os"
	"reflect"
	"testing"
)

func TestCaptureArchiveMatchesColdFormatsAndReleases(t *testing.T) {
	for _, certificates := range []bool{false, true} {
		t.Run(map[bool]string{false: "ordinary", true: "certificates"}[certificates], func(t *testing.T) {
			f := seedCertificates(t)
			selection := CertificateSelection{Ordinary: &Selection{AllDevices: true, Kinds: []Kind{Plain, Binary}}}
			if certificates {
				selection.OperationIDs = []string{publicOperation, privateOperation}
			}
			identity := archiveIdentity(t)
			cold, live := archiveOptions(t, identity), archiveOptions(t, identity)
			r := open(t, f, DefaultLimits())
			var err error
			if certificates {
				_, err = r.WriteCertificateArchive(context.Background(), selection, DefaultCaptureLimits().CertificateBytes, cold)
			} else {
				_, err = r.WriteArchive(context.Background(), *selection.Ordinary, cold)
			}
			require(t, err)
			require(t, r.Close())
			db := liveFixture(t, f)
			result, err := CaptureArchive(context.Background(), f.dir, selection, DefaultCaptureLimits(), live)
			require(t, err)
			if result.Path != live.OutputPath || result.CiphertextBytes == 0 {
				t.Fatal("missing publication result")
			}
			first, _ := unpackArchive(t, cold.OutputPath, identity)
			second, _ := unpackArchive(t, live.OutputPath, identity)
			withoutCreationTime(t, first)
			withoutCreationTime(t, second)
			if !reflect.DeepEqual(first, second) {
				t.Fatal("live payload, metadata or passwords differ from cold archive")
			}
			require(t, db.Close())
			assertCaptureReleased(t, f.dir)
		})
	}
}

func TestCaptureArchiveFailuresReleaseOwnership(t *testing.T) {
	f := seed(t)
	identity := archiveIdentity(t)
	for _, mode := range []string{"nil-selection", "cancel", "source-limit", "output-limit", "existing", "bad-recipient"} {
		t.Run(mode, func(t *testing.T) {
			limits := DefaultCaptureLimits()
			options := archiveOptions(t, identity)
			selection := CertificateSelection{Ordinary: &Selection{AllDevices: true, Kinds: []Kind{Plain}}}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch mode {
			case "nil-selection":
				selection.Ordinary = nil
			case "cancel":
				cancel()
			case "source-limit":
				limits.Workspace.SourceBytes = 1
			case "output-limit":
				limits.Workspace.OutputBytes = 1
			case "existing":
				require(t, os.WriteFile(options.OutputPath, []byte("existing"), 0600))
			case "bad-recipient":
				options.Recipient = identity.String()
			}
			result, err := CaptureArchive(ctx, f.dir, selection, limits, options)
			if err == nil || result.Path != "" {
				t.Fatal("failed capture reported publication")
			}
			if mode == "existing" {
				data, e := os.ReadFile(options.OutputPath)
				require(t, e)
				if string(data) != "existing" {
					t.Fatal("existing output changed")
				}
			} else if _, e := os.Stat(options.OutputPath); !os.IsNotExist(e) {
				t.Fatal("failed output exists")
			}
			assertCaptureReleased(t, f.dir)
		})
	}
}
