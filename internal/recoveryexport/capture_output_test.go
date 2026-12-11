package recoveryexport

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/BlackVS/gonetik/internal/capturework"
	"github.com/BlackVS/gonetik/internal/certcontainer"
)

func TestPreparedOutputReservation(t *testing.T) {
	base := seedCertificates(t)
	for _, v2 := range []bool{false, true} {
		for _, mode := range []string{"success", "cancel-after-publication", "reservation", "archive-limit", "cancel", "disk-full", "link-failure"} {
			name := mode
			if v2 {
				name = "v2-" + name
			}
			t.Run(name, func(t *testing.T) {
				f := clone(t, base)
				l := fixtureCaptureLimits()
				if mode == "reservation" {
					l.Workspace.OutputBytes = 64
				}
				s := Selection{DeviceIDs: []int64{1}, Kinds: []Kind{Plain}}
				cs := CertificateSelection{Ordinary: &s}
				if v2 {
					cs.OperationIDs = []string{publicOperation}
				}
				p, err := prepareSource(context.Background(), f.dir, cs, l)
				require(t, err)
				defer p.Close()
				identity := archiveIdentity(t)
				o := archiveOptions(t, identity)
				if mode == "archive-limit" {
					o.Limits.CiphertextBytes = 64
				}
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				ops := defaultArchiveOps()
				originalCreate := ops.create
				var staged string
				ops.create = func(path string) (archiveFile, error) {
					staged = path
					f, e := originalCreate(path)
					if e != nil {
						return nil, e
					}
					return &interruptedArchiveFile{archiveFile: f, mode: mode, cancel: cancel}, nil
				}
				if mode == "link-failure" {
					ops.link = func(string, string) error { return errors.New("synthetic cross-filesystem refusal") }
				}
				if mode == "cancel-after-publication" {
					ops.link = func(old, new string) error {
						e := os.Link(old, new)
						if e == nil {
							cancel()
						}
						return e
					}
				}
				var result ArchiveResult
				if v2 {
					result, err = p.archiveWriter().writeCertificateArchive(ctx, cs, certcontainer.MaxBytes, o, ops)
				} else {
					result, err = p.archiveWriter().writeArchive(ctx, s, o, ops)
				}
				if staged == "" || filepath.Base(staged) != "archive.age" || filepath.Dir(filepath.Dir(filepath.Dir(staged))) != f.dir {
					t.Fatal("output escaped owned capture namespace")
				}
				if mode == "success" || mode == "cancel-after-publication" {
					require(t, err)
					if result.CiphertextBytes > l.Workspace.OutputBytes {
						t.Fatal("reservation exceeded")
					}
					unpackArchive(t, o.OutputPath, identity)
				} else {
					if err == nil {
						t.Fatal("failed capture published success")
					}
					if _, e := os.Stat(o.OutputPath); !os.IsNotExist(e) {
						t.Fatal("partial archive published", e)
					}
					if mode == "cancel" && !errors.Is(err, context.Canceled) {
						t.Fatal("cancellation lost", err)
					}
				}
				if _, e := os.Stat(staged); !os.IsNotExist(e) {
					t.Fatal("normal return leaked ciphertext", e)
				}
				// A second attempt cannot evade the reservation, even after failure.
				o.OutputPath = filepath.Join(filepath.Dir(o.OutputPath), "second.age")
				if _, e := p.archiveWriter().writeArchive(context.Background(), s, o, defaultArchiveOps()); e == nil {
					t.Fatal("second output admitted")
				}
				require(t, p.Close())
				assertCaptureReleased(t, f.dir)
			})
		}
	}
}

type interruptedArchiveFile struct {
	archiveFile
	mode   string
	cancel context.CancelFunc
}

func (f *interruptedArchiveFile) Write(b []byte) (int, error) {
	if f.mode == "disk-full" {
		return 0, errors.New("synthetic storage exhaustion")
	}
	n, err := f.archiveFile.Write(b)
	if f.mode == "cancel" {
		f.cancel()
	}
	if f.mode == "partial" {
		os.Exit(23)
	}
	return n, err
}

func TestCaptureOutputProcessHelper(t *testing.T) {
	dir := os.Getenv("GONETIK_OUTPUT_TEST_DIR")
	if dir == "" {
		return
	}
	s := Selection{DeviceIDs: []int64{1}, Kinds: []Kind{Plain}}
	p, err := prepareSource(context.Background(), dir, CertificateSelection{Ordinary: &s}, fixtureCaptureLimits())
	require(t, err)
	defer p.Close()
	mode := os.Getenv("GONETIK_OUTPUT_TEST_MODE")
	o := ArchiveOptions{OutputPath: os.Getenv("GONETIK_OUTPUT_TEST_PATH"), Recipient: os.Getenv("GONETIK_OUTPUT_TEST_RECIPIENT"), ProducerVersion: "test", Limits: DefaultArchiveLimits()}
	ops := defaultArchiveOps()
	create := ops.create
	ops.create = func(path string) (archiveFile, error) {
		f, e := create(path)
		if e != nil {
			return nil, e
		}
		return &interruptedArchiveFile{archiveFile: f, mode: mode}, nil
	}
	ops.link = func(old, new string) error {
		if mode == "before-publication" {
			os.Exit(23)
		}
		if e := os.Link(old, new); e != nil {
			return e
		}
		os.Exit(23)
		return nil
	}
	_, err = p.archiveWriter().writeArchive(context.Background(), s, o, ops)
	t.Fatalf("child did not reach interruption point: %v", err)
}

func TestCaptureOutputProcessDeath(t *testing.T) {
	base := seed(t)
	for _, mode := range []string{"partial", "before-publication", "after-publication"} {
		t.Run(mode, func(t *testing.T) {
			f := clone(t, base)
			identity := archiveIdentity(t)
			o := archiveOptions(t, identity)
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestCaptureOutputProcessHelper$")
			cmd.Env = append(os.Environ(), "GONETIK_OUTPUT_TEST_DIR="+f.dir, "GONETIK_OUTPUT_TEST_MODE="+mode, "GONETIK_OUTPUT_TEST_PATH="+o.OutputPath, "GONETIK_OUTPUT_TEST_RECIPIENT="+identity.Recipient().String())
			output, err := cmd.CombinedOutput()
			var exit *exec.ExitError
			if !errors.As(err, &exit) || exit.ExitCode() != 23 {
				t.Fatalf("child failed to reach crash point: %v %s", err, output)
			}
			files, err := filepath.Glob(filepath.Join(f.dir, ".gonetik-captures-v1", "capture-*", "archive.age"))
			require(t, err)
			if len(files) != 1 {
				t.Fatal("crash fixture has no abandoned output")
			}
			before, err := os.ReadFile(files[0])
			require(t, err)
			if len(before) == 0 {
				t.Fatal("crash fixture has no ciphertext")
			}
			if mode != "after-publication" {
				if _, e := os.Stat(o.OutputPath); !os.IsNotExist(e) {
					t.Fatal("partial publication")
				}
			}
			// A new owner must clear the previous output before reserving any capacity.
			w, err := capturework.Open(context.Background(), f.dir, fixtureCaptureLimits().Workspace)
			require(t, err)
			if _, e := os.Stat(files[0]); !os.IsNotExist(e) {
				t.Fatal("orphan output survived admission", e)
			}
			require(t, w.Close())
			assertCaptureReleased(t, f.dir)
			if mode == "after-publication" {
				members, _ := unpackArchive(t, o.OutputPath, identity)
				if len(members) == 0 {
					t.Fatal("published archive lost")
				}
				after, e := os.ReadFile(o.OutputPath)
				require(t, e)
				if string(after) != string(before) {
					t.Fatal("cleanup changed published ciphertext")
				}
			}
		})
	}
}
