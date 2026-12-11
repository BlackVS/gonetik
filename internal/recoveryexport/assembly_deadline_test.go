package recoveryexport

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/BlackVS/gonetik/internal/certcontainer"
)

type deadlineSource struct {
	archiveSource
	check func(context.Context)
}

func (s deadlineSource) Read(ctx context.Context, selection Selection, visit func(Content) error) ([]Device, error) {
	s.check(ctx)
	return s.archiveSource.Read(ctx, selection, visit)
}

func (s deadlineSource) ReadCertificates(ctx context.Context, selection CertificateSelection, limit int64, ordinary func(Content) error, visit func(CertificateContent) error) ([]Device, error) {
	s.check(ctx)
	return s.archiveSource.ReadCertificates(ctx, selection, limit, ordinary, visit)
}

type deadlineFile struct {
	archiveFile
	beforeWrite func()
}

func (f deadlineFile) Write(b []byte) (int, error) {
	f.beforeWrite()
	return f.archiveFile.Write(b)
}

func TestPreparedAssemblyDeadline(t *testing.T) {
	base := seedCertificates(t)
	for _, v2 := range []bool{false, true} {
		for _, mode := range []string{"source", "output", "caller", "cancel", "published"} {
			name := mode
			if v2 {
				name = "v2-" + name
			}
			t.Run(name, func(t *testing.T) {
				f := clone(t, base)
				limits := fixtureCaptureLimits()
				limits.AssemblyTimeout = time.Second
				if mode == "published" {
					limits.AssemblyTimeout = 5 * time.Second
				}
				s := Selection{DeviceIDs: []int64{1}, Kinds: []Kind{Plain}}
				cs := CertificateSelection{Ordinary: &s}
				if v2 {
					cs.OperationIDs = []string{publicOperation}
				}
				p, err := prepareSource(context.Background(), f.dir, cs, limits)
				require(t, err)
				defer p.Close()
				identity := archiveIdentity(t)
				o := archiveOptions(t, identity)
				parent, cancel := context.WithCancel(context.Background())
				defer cancel()
				if mode == "caller" {
					var stop context.CancelFunc
					parent, stop = context.WithTimeout(parent, 100*time.Millisecond)
					defer stop()
				}
				writer := p.archiveWriter()
				reserve := writer.stageOutput
				var assembly context.Context
				started := time.Now()
				writer.stageOutput = func(ctx context.Context) (string, int64, error) {
					assembly = ctx
					deadline, ok := ctx.Deadline()
					if !ok {
						t.Fatal("assembly has no deadline")
					}
					if mode == "caller" {
						want, _ := parent.Deadline()
						if !deadline.Equal(want) {
							t.Fatal("caller deadline was extended")
						}
					} else if deadline.Before(started.Add(limits.AssemblyTimeout)) {
						t.Fatal("assembly budget started before assembly")
					}
					return reserve(ctx)
				}
				wait := func() {
					timer := time.NewTimer(10 * time.Second)
					defer timer.Stop()
					select {
					case <-assembly.Done():
					case <-timer.C:
						t.Fatal("assembly deadline was not enforced")
					}
				}
				writer.source = deadlineSource{archiveSource: p, check: func(ctx context.Context) {
					if ctx != assembly {
						t.Fatal("source did not receive assembly context")
					}
					if mode == "source" || mode == "caller" {
						wait()
					}
				}}
				ops := defaultArchiveOps()
				create := ops.create
				var staged string
				ops.create = func(path string) (archiveFile, error) {
					staged = path
					file, e := create(path)
					if e != nil {
						return nil, e
					}
					return deadlineFile{archiveFile: file, beforeWrite: func() {
						if mode == "output" {
							wait()
						}
						if mode == "cancel" {
							cancel()
						}
					}}, nil
				}
				if mode == "published" {
					ops.link = func(old, new string) error {
						if e := os.Link(old, new); e != nil {
							return e
						}
						wait()
						return nil
					}
				}
				var result ArchiveResult
				if v2 {
					result, err = writer.writeCertificateArchive(parent, cs, certcontainer.MaxBytes, o, ops)
				} else {
					result, err = writer.writeArchive(parent, s, o, ops)
				}
				if mode == "published" {
					require(t, err)
					if result.Path == "" {
						t.Fatal("published result lost")
					}
					unpackArchive(t, o.OutputPath, identity)
				} else {
					want := context.DeadlineExceeded
					if mode == "cancel" {
						want = context.Canceled
					}
					if !errors.Is(err, want) {
						t.Fatalf("got %v, want %v", err, want)
					}
					if _, e := os.Stat(o.OutputPath); !os.IsNotExist(e) {
						t.Fatal("partial archive published", e)
					}
				}
				if staged == "" {
					t.Fatal("output boundary not exercised")
				}
				if _, e := os.Stat(staged); !os.IsNotExist(e) {
					t.Fatal("staging leaked", e)
				}
				require(t, p.Close())
				assertCaptureReleased(t, f.dir)
			})
		}
	}
}

func TestPreparedAssemblyTimeoutRequired(t *testing.T) {
	f := seed(t)
	for _, duration := range []time.Duration{0, -time.Second} {
		limits := fixtureCaptureLimits()
		limits.AssemblyTimeout = duration
		s := Selection{DeviceIDs: []int64{1}, Kinds: []Kind{Plain}}
		p, err := prepareSource(context.Background(), f.dir, CertificateSelection{Ordinary: &s}, limits)
		if p != nil || err == nil {
			t.Fatal("invalid assembly timeout admitted")
		}
		if _, e := os.Stat(filepath.Join(f.dir, ".gonetik-captures-v1")); !os.IsNotExist(e) {
			t.Fatal("invalid limits created workspace", e)
		}
	}
}
