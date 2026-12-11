package recoveryexport

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/BlackVS/gonetik/internal/certcontainer"
)

// Test-only source. Production capture must retain encrypted spools and pins,
// not plaintext payloads in memory. These small fixtures already passed Reader validation.
type retainedFixture struct {
	selection    Selection
	certificates CertificateSelection
	devices      []Device
	ordinary     []Content
	certs        []CertificateContent
	fail         error
	afterVisit   func()
	calls        int
}

func (s *retainedFixture) visit(ctx context.Context, ordinary func(Content) error, certificate func(CertificateContent) error) ([]Device, error) {
	s.calls++
	for _, c := range s.ordinary {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if err := ordinary(c); err != nil {
			return nil, err
		}
		if s.afterVisit != nil {
			s.afterVisit()
		}
		if s.fail != nil {
			return nil, s.fail
		}
	}
	for _, c := range s.certs {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if err := certificate(c); err != nil {
			return nil, err
		}
	}
	return s.devices, s.fail
}
func (s *retainedFixture) Read(ctx context.Context, selection Selection, visit func(Content) error) ([]Device, error) {
	if !reflect.DeepEqual(selection, s.selection) {
		return nil, errors.New("frozen selection mismatch")
	}
	return s.visit(ctx, visit, nil)
}
func (s *retainedFixture) ReadCertificates(ctx context.Context, selection CertificateSelection, max int64, ordinary func(Content) error, visit func(CertificateContent) error) ([]Device, error) {
	if !reflect.DeepEqual(selection, s.certificates) {
		return nil, errors.New("frozen certificate selection mismatch")
	}
	for _, c := range s.certs {
		if int64(len(c.Data())) > max {
			return nil, errors.New("certificate byte limit")
		}
	}
	return s.visit(ctx, ordinary, visit)
}
func retainFixture(t *testing.T, r *Reader, v2 bool) *retainedFixture {
	t.Helper()
	s := &retainedFixture{selection: Selection{DeviceIDs: []int64{2}, Kinds: []Kind{Binary, Plain}}}
	var err error
	ordinary := func(c Content) error { s.ordinary = append(s.ordinary, c); return nil }
	if v2 {
		s.certificates, err = normalizeCertificateSelection(CertificateSelection{Ordinary: &s.selection, OperationIDs: []string{privateOperation, publicOperation}})
		require(t, err)
		s.devices, err = r.ReadCertificates(context.Background(), s.certificates, certcontainer.MaxBytes, ordinary, func(c CertificateContent) error { s.certs = append(s.certs, c); return nil })
	} else {
		s.devices, err = r.Read(context.Background(), s.selection, ordinary)
	}
	require(t, err)
	return s
}
func withoutCreationTime(t *testing.T, members map[string][]byte) {
	t.Helper()
	var manifest map[string]json.RawMessage
	require(t, json.Unmarshal(members["manifest.json"], &manifest))
	delete(manifest, "created_at")
	var err error
	members["manifest.json"], err = json.Marshal(manifest)
	require(t, err)
}
func TestArchiveAssemblyWithoutSourceFiles(t *testing.T) {
	for _, v2 := range []bool{false, true} {
		t.Run(map[bool]string{false: "v1", true: "mixed-v2"}[v2], func(t *testing.T) {
			f := seedCertificates(t)
			r := open(t, f, DefaultLimits())
			retained := retainFixture(t, r, v2)
			identity := archiveIdentity(t)
			original := archiveOptions(t, identity)
			var expected ArchiveResult
			var err error
			if v2 {
				expected, err = r.WriteCertificateArchive(context.Background(), retained.certificates, certcontainer.MaxBytes, original)
			} else {
				expected, err = r.WriteArchive(context.Background(), retained.selection, original)
			}
			require(t, err)
			require(t, r.Close())
			// The original database, key and blob paths no longer exist during assembly.
			require(t, os.Rename(f.dir, f.dir+".unavailable"))
			assembler := &archiveWriter{source: retained, sourceDirs: []string{f.dir}}
			output := archiveOptions(t, identity)
			var got ArchiveResult
			if v2 {
				got, err = assembler.writeCertificateArchive(context.Background(), retained.certificates, certcontainer.MaxBytes, output, defaultArchiveOps())
			} else {
				got, err = assembler.writeArchive(context.Background(), retained.selection, output, defaultArchiveOps())
			}
			require(t, err)
			if got.DeviceCount != expected.DeviceCount || got.ArtifactCount != expected.ArtifactCount {
				t.Fatal("inventory or artifact count changed")
			}
			first, firstOrder := unpackArchive(t, original.OutputPath, identity)
			second, secondOrder := unpackArchive(t, output.OutputPath, identity)
			withoutCreationTime(t, first)
			withoutCreationTime(t, second)
			if !reflect.DeepEqual(first, second) || !reflect.DeepEqual(firstOrder, secondOrder) {
				t.Fatal("payload, manifest or password associations changed")
			}
		})
	}
}
func TestArchiveSourceFailureAndCancellationNeverPublish(t *testing.T) {
	f := seedCertificates(t)
	r := open(t, f, DefaultLimits())
	base := retainFixture(t, r, false)
	for _, mode := range []string{"failure", "cancel", "recipient", "selection", "source-root", "staging-root"} {
		t.Run(mode, func(t *testing.T) {
			source := *base
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			stage := t.TempDir()
			writer := &archiveWriter{source: &source, sourceDirs: []string{f.dir, stage}}
			options := archiveOptions(t, archiveIdentity(t))
			selection := source.selection
			switch mode {
			case "failure":
				source.fail = errors.New("source unavailable after first artifact")
			case "cancel":
				source.afterVisit = cancel
			case "recipient":
				options.Recipient = "invalid"
			case "selection":
				selection = Selection{DeviceIDs: []int64{1}, Kinds: []Kind{Plain}}
			case "source-root":
				options.OutputPath = filepath.Join(f.dir, "out.age")
			case "staging-root":
				options.OutputPath = filepath.Join(stage, "out.age")
			}
			_, err := writer.writeArchive(ctx, selection, options, defaultArchiveOps())
			if err == nil {
				t.Fatal("invalid assembly succeeded")
			}
			if mode == "cancel" && !errors.Is(err, context.Canceled) {
				t.Fatal("cancellation lost", err)
			}
			if _, err := os.Stat(options.OutputPath); !os.IsNotExist(err) {
				t.Fatal("partial output published", err)
			}
			files, err := filepath.Glob(filepath.Join(filepath.Dir(options.OutputPath), ".gonetik-export-*"))
			require(t, err)
			if len(files) != 0 {
				t.Fatal("assembly workspace leaked")
			}
			if (mode == "recipient" || mode == "source-root" || mode == "staging-root") && source.calls != 0 {
				t.Fatal("source consumed before output validation")
			}
		})
	}
}
