package capturework

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/BlackVS/gonetik/internal/stateaccess"
)

func testLimits() Limits {
	return Limits{SourceBytes: 1 << 20, OutputBytes: 1 << 20, InstanceBytes: 2 << 20, Entries: 100}
}
func openTest(t *testing.T, dir string, limits Limits) *Workspace {
	t.Helper()
	w, err := Open(context.Background(), dir, limits)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := w.Close(); err != nil {
			t.Error(err)
		}
	})
	return w
}
func seedPin(t *testing.T, dir string) (string, string) {
	t.Helper()
	id := strings.Repeat("a", 32)
	path := filepath.Join(dir, "blobs", id[:2], id+".age")
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("opaque ciphertext fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	return id, path
}

func TestEncryptedSpoolAndPinnedLifetime(t *testing.T) {
	dir := t.TempDir()
	id, source := seedPin(t, dir)
	w := openTest(t, dir, testLimits())
	ctx := context.Background()
	g, err := w.Artifacts(ctx)
	if err != nil {
		t.Fatal(err)
	}
	name, err := w.Pin(ctx, id)
	g.Close()
	if err != nil {
		t.Fatal(err)
	}
	pinned, err := w.PinPath(name)
	if err != nil {
		t.Fatal(err)
	}
	a, _ := os.Stat(source)
	b, _ := os.Stat(pinned)
	if !os.SameFile(a, b) || w.used != a.Size() {
		t.Fatal("pin not retained or fully charged")
	}
	if err := os.Remove(source); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(pinned); err != nil || string(got) != "opaque ciphertext fixture" {
		t.Fatal("pin lost after source removal", err)
	}
	text := []byte("selected compressed text bytes must never be persisted as plaintext")
	spool, err := w.WriteText(ctx, bytes.NewReader(text))
	if err != nil {
		t.Fatal(err)
	}
	disk, err := os.ReadFile(filepath.Join(w.dir, spool))
	if err != nil || bytes.Contains(disk, text) || bytes.Contains(disk, []byte(w.identity.String())) {
		t.Fatal("plaintext or identity persisted", err)
	}
	err = w.ReadText(ctx, spool, func(r io.Reader) error {
		got, err := io.ReadAll(r)
		if !bytes.Equal(got, text) {
			t.Error("spool mismatch")
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	// Check that a separate source hard link survives our namespace cleanup.
	if err := os.Link(pinned, source); err != nil {
		t.Fatal(err)
	}
	workspacePath := w.dir
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(workspacePath); !os.IsNotExist(err) {
		t.Fatal("workspace survived", err)
	}
	if _, err := os.Stat(source); err != nil {
		t.Fatal("original removed", err)
	}
	if _, err := os.Stat(filepath.Join(dir, ".gonetik-capture.lock")); err != nil {
		t.Fatal("permanent lock removed", err)
	}
	if _, err := w.PinPath(name); err == nil {
		t.Fatal("closed workspace usable")
	}
}

type failedReader struct{}

func (failedReader) Read([]byte) (int, error) { return 0, errors.New("injected input failure") }

type shortWriter struct{}

func (shortWriter) Write(p []byte) (int, error) { return len(p) / 2, nil }

func TestWorkspaceBudgetsAndFailures(t *testing.T) {
	for _, kind := range []string{"invalid", "overflow", "entries", "spool", "pin", "input", "cancel", "short-write"} {
		t.Run(kind, func(t *testing.T) {
			dir := t.TempDir()
			limits := testLimits()
			if kind == "invalid" {
				limits.OutputBytes = 0
			}
			if kind == "overflow" {
				limits.SourceBytes = 1<<63 - 1
			}
			if kind == "invalid" || kind == "overflow" {
				if w, err := Open(context.Background(), dir, limits); err == nil {
					w.Close()
					t.Fatal("invalid reservation admitted")
				}
				return
			}
			if kind == "entries" {
				limits.Entries = 1
			}
			if kind == "spool" || kind == "pin" {
				limits.SourceBytes = 10
			}
			w := openTest(t, dir, limits)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var err error
			switch kind {
			case "pin":
				id, _ := seedPin(t, dir)
				_, err = w.Pin(ctx, id)
			case "input":
				_, err = w.WriteText(ctx, failedReader{})
			case "cancel":
				cancel()
				_, err = w.WriteText(ctx, strings.NewReader("x"))
			case "entries":
				if _, err = w.WriteText(ctx, strings.NewReader("x")); err != nil {
					t.Fatal(err)
				}
				_, err = w.WriteText(ctx, strings.NewReader("x"))
			case "short-write":
				cw := chargedWriter{ctx: ctx, w: w, out: shortWriter{}}
				_, err = cw.Write([]byte("1234"))
				if !errors.Is(err, io.ErrShortWrite) || w.used != 2 {
					t.Fatal("short write accounting", err)
				}
			default:
				_, err = w.WriteText(ctx, strings.NewReader("x"))
			}
			if err == nil {
				t.Fatal("failure accepted")
			}
			if w.used > w.limits.SourceBytes {
				t.Fatal("source budget exceeded")
			}
			if err := w.Close(); err != nil {
				t.Fatal(err)
			}
			openTest(t, dir, testLimits())
		})
	}
}

func TestCleanupRejectsUnknownEntriesAndLinks(t *testing.T) {
	for _, kind := range []string{"unknown", "nested", "symlink", "output-symlink", "unknown-root"} {
		t.Run(kind, func(t *testing.T) {
			dir := t.TempDir()
			w := openTest(t, dir, testLimits())
			good, err := w.WriteText(context.Background(), strings.NewReader("x"))
			if err != nil {
				t.Fatal(err)
			}
			bad := filepath.Join(w.dir, "unowned")
			switch kind {
			case "nested":
				err = os.Mkdir(bad, 0700)
			case "symlink", "output-symlink":
				bad = filepath.Join(w.dir, "text-"+strings.Repeat("b", 32)+".age")
				if kind == "output-symlink" {
					bad = filepath.Join(w.dir, "archive.age")
				}
				target := filepath.Join(t.TempDir(), "outside")
				if err := os.WriteFile(target, []byte("outside"), 0600); err != nil {
					t.Fatal(err)
				}
				if err = os.Symlink(target, bad); err != nil {
					if runtime.GOOS != "windows" {
						t.Fatal(err)
					}
					t.Skipf("symlink unavailable: %v", err)
				}
			case "unknown-root":
				bad = filepath.Join(w.root, "unowned")
				err = os.Mkdir(bad, 0700)
			default:
				err = os.WriteFile(bad, []byte("unowned"), 0600)
			}
			if err != nil {
				t.Fatal(err)
			}
			if kind != "unknown-root" {
				if err := w.Close(); err == nil {
					t.Fatal("unexpected entry was cleaned")
				}
				if _, err := os.Stat(filepath.Join(w.dir, good)); err != nil {
					t.Fatal("cleanup deleted before validation", err)
				}
			} else {
				if err := w.Close(); err != nil {
					t.Fatal(err)
				}
			}
			if next, err := Open(context.Background(), dir, testLimits()); err == nil {
				next.Close()
				t.Fatal("unknown orphan accepted")
			}
			if _, err := os.Lstat(bad); err != nil {
				t.Fatal("unknown entry removed", err)
			}
			if err := os.Remove(bad); err != nil {
				t.Fatal(err)
			}
			openTest(t, dir, testLimits())
		})
	}
}

func TestWorkspaceProcessHelper(t *testing.T) {
	dir := os.Getenv("GONETIK_WORKSPACE_TEST_DIR")
	if dir == "" {
		return
	}
	w, err := Open(context.Background(), dir, testLimits())
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	for i := 0; i < 40; i++ {
		if _, err := w.WriteText(context.Background(), strings.NewReader("ephemeral")); err != nil {
			t.Fatal(err)
		}
	}
	path, _, err := w.ReserveOutput(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(path, []byte("incomplete encrypted output"), 0600); err != nil {
		t.Fatal(err)
	}
	fmt.Println(filepath.Base(w.dir))
	io.Copy(io.Discard, os.Stdin)
}

func TestSpoolCancellationAndAuthentication(t *testing.T) {
	w := openTest(t, t.TempDir(), testLimits())
	name, err := w.WriteText(context.Background(), strings.NewReader("private text"))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	err = w.ReadText(ctx, name, func(r io.Reader) error {
		cancel()
		_, err := io.ReadAll(r)
		if !errors.Is(err, context.Canceled) {
			t.Error("read ignored cancellation", err)
		}
		return err
	})
	if err == nil {
		t.Fatal("cancelled spool read succeeded")
	}
	path := filepath.Join(w.dir, name)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	data[len(data)-1] ^= 1
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	if err := w.ReadText(context.Background(), name, func(r io.Reader) error { _, err := io.Copy(io.Discard, r); return err }); err == nil {
		t.Fatal("corrupt spool authenticated")
	}
	if err := w.ReadText(context.Background(), "../outside", func(io.Reader) error { return nil }); err == nil {
		t.Fatal("path traversal accepted")
	}
}

func TestPinRejectsLinkedSource(t *testing.T) {
	dir := t.TempDir()
	id, path := seedPin(t, dir)
	target := filepath.Join(t.TempDir(), "external.age")
	if err := os.Rename(path, target); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, path); err != nil {
		if runtime.GOOS != "windows" {
			t.Fatal(err)
		}
		t.Skipf("symlink unavailable: %v", err)
	}
	w := openTest(t, dir, testLimits())
	if _, err := w.Pin(context.Background(), id); err == nil {
		t.Fatal("linked source pinned")
	}
	if _, err := w.Pin(context.Background(), "../outside"); err == nil {
		t.Fatal("invalid blob ID accepted")
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(target); err != nil {
		t.Fatal("external file removed", err)
	}
}

func TestProcessDeathAndConcurrentCleanup(t *testing.T) {
	dir := t.TempDir()
	cmd := exec.Command(os.Args[0], "-test.run=^TestWorkspaceProcessHelper$")
	cmd.Env = append(os.Environ(), "GONETIK_WORKSPACE_TEST_DIR="+dir)
	input, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	defer input.Close()
	output, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	ready := make(chan string, 1)
	go func() { line, _ := bufio.NewReader(output).ReadString('\n'); ready <- strings.TrimSpace(line) }()
	var name string
	select {
	case name = <-ready:
	case <-time.After(15 * time.Second):
		t.Fatal("child did not stage sources")
	}
	if !strings.HasPrefix(name, "capture-") {
		t.Fatalf("child failed: %q", name)
	}
	orphan := filepath.Join(dir, rootName, name)
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	if peer, err := Open(ctx, dir, testLimits()); err == nil {
		peer.Close()
		t.Fatal("cleaner entered active workspace")
	}
	cancel()
	entries, err := os.ReadDir(orphan)
	if err != nil || len(entries) != 41 {
		t.Fatal("active workspace changed", err)
	}
	ctx, cancel = context.WithTimeout(context.Background(), 100*time.Millisecond)
	if owner, err := stateaccess.Open(ctx, dir, true); err == nil {
		owner.Close()
		t.Fatal("rotation passed live workspace")
	}
	cancel()
	if err := cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = cmd.Wait()
	peer := openTest(t, dir, testLimits())
	if _, err := os.Stat(orphan); !os.IsNotExist(err) {
		t.Fatal("orphan not cleaned", err)
	}
	if filepath.Base(peer.dir) == name {
		t.Fatal("capture identity reused")
	}
}
