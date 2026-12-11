package stateaccess

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func TestOwnerProcessHelper(t *testing.T) {
	dir := os.Getenv("GONETIK_LOCK_TEST_DIR")
	if dir == "" {
		return
	}
	o, err := Open(context.Background(), dir, false)
	if err != nil {
		t.Fatal(err)
	}
	defer o.Close()
	if os.Getenv("GONETIK_LOCK_TEST_ARTIFACT") == "1" {
		g, err := o.Artifacts(context.Background(), false)
		if err != nil {
			t.Fatal(err)
		}
		defer g.Close()
	}
	if os.Getenv("GONETIK_LOCK_TEST_BLOB") == "1" {
		g, err := o.BlobWork(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		defer g.Close()
	}
	if os.Getenv("GONETIK_LOCK_TEST_BLOB_GATE") == "1" {
		g, err := acquire(context.Background(), filepath.Join(dir, ".gonetik-blob-admission.lock"), true)
		if err != nil {
			t.Fatal(err)
		}
		defer g.Close()
	}
	fmt.Println("ready")
	io.Copy(io.Discard, os.Stdin)
}

func TestProcessOwnershipAndDeath(t *testing.T) {
	for _, mode := range []string{"state", "artifact", "blob", "blob_gate"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			cmd := exec.Command(os.Args[0], "-test.run=^TestOwnerProcessHelper$")
			cmd.Env = append(os.Environ(), "GONETIK_LOCK_TEST_DIR="+dir)
			if mode == "artifact" {
				cmd.Env = append(cmd.Env, "GONETIK_LOCK_TEST_ARTIFACT=1")
			}
			if mode == "blob" {
				cmd.Env = append(cmd.Env, "GONETIK_LOCK_TEST_BLOB=1")
			}
			if mode == "blob_gate" {
				cmd.Env = append(cmd.Env, "GONETIK_LOCK_TEST_BLOB_GATE=1")
			}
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
			if err = cmd.Start(); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
			ready := make(chan string, 1)
			go func() { line, _ := bufio.NewReader(output).ReadString('\n'); ready <- line }()
			select {
			case line := <-ready:
				if line != "ready\n" {
					t.Fatalf("child: %q", line)
				}
			case <-time.After(10 * time.Second):
				t.Fatal("child did not acquire ownership")
			}
			ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
			defer cancel()
			if o, err := Open(ctx, dir, true); err == nil {
				o.Close()
				t.Fatal("exclusive owner admitted alongside child")
			}
			peer, err := Open(context.Background(), dir, false)
			if err != nil {
				t.Fatal(err)
			}
			if mode == "artifact" {
				ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
				g, err := peer.Artifacts(ctx, true)
				cancel()
				if err == nil {
					g.Close()
					t.Fatal("destructive operation passed shared pin guard")
				}
			}
			if mode == "blob" || mode == "blob_gate" {
				ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
				g, err := peer.BlobWork(ctx)
				cancel()
				if g != nil {
					g.Close()
				}
				if !errors.Is(err, context.DeadlineExceeded) {
					t.Fatalf("blob work passed child or lost deadline: %v", err)
				}
			}
			peer.Close()
			if err := cmd.Process.Kill(); err != nil {
				t.Fatal(err)
			}
			_ = cmd.Wait()
			o, err := Open(context.Background(), dir, true)
			if err != nil {
				t.Fatal(err)
			}
			g, err := o.Artifacts(context.Background(), true)
			if err != nil {
				t.Fatal(err)
			}
			g.Close()
			if mode == "blob" || mode == "blob_gate" {
				g, err := o.BlobWork(context.Background())
				if err != nil {
					t.Fatal(err)
				}
				g.Close()
				if _, err := os.Stat(filepath.Join(dir, ".gonetik-blob-work.lock")); err != nil {
					t.Fatal("blob lock inode removed", err)
				}
			}
			o.Close()
			if _, err := os.Stat(filepath.Join(dir, ".gonetik-state.lock")); err != nil {
				t.Fatal("lock inode removed", err)
			}
		})
	}
}

func TestBlobWorkAdmission(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	o, err := Open(ctx, dir, false)
	if err != nil {
		t.Fatal(err)
	}
	defer o.Close()
	peer, err := Open(ctx, dir, false)
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	g, err := o.BlobWork(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	info, err := os.Stat(filepath.Join(dir, ".gonetik-blob-work.lock"))
	if err != nil {
		t.Fatal(err)
	}
	// Separate handles in one process must exclude each other too.
	short, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
	blocked, err := peer.BlobWork(short)
	cancel()
	if blocked != nil {
		blocked.Close()
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected deadline: %v", err)
	}
	// A caller without a deadline must still be bounded by waitLimit.
	start := time.Now()
	blocked, err = peer.BlobWork(ctx)
	if blocked != nil {
		blocked.Close()
	}
	if !errors.Is(err, context.DeadlineExceeded) || time.Since(start) > 3*waitLimit {
		t.Fatalf("unbounded default wait: %v, %v", time.Since(start), err)
	}
	// Blob admission does not reserve artifacts or serialize different instances.
	a, err := peer.Artifacts(ctx, true)
	if err != nil {
		t.Fatal(err)
	}
	a.Close()
	other, err := Open(ctx, t.TempDir(), false)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	g2, err := other.BlobWork(ctx)
	if err != nil {
		t.Fatal(err)
	}
	g2.Close()
	if err := g.Close(); err != nil {
		t.Fatal(err)
	}
	if err := g.Close(); err != nil {
		t.Fatal(err)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	blocked, err = peer.BlobWork(cancelled)
	if blocked != nil {
		blocked.Close()
	}
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected cancellation: %v", err)
	}
	g2, err = peer.BlobWork(ctx)
	if err != nil {
		t.Fatal(err)
	}
	g2.Close()
	after, err := os.Stat(filepath.Join(dir, ".gonetik-blob-work.lock"))
	if err != nil || !os.SameFile(info, after) {
		t.Fatalf("lock identity changed: %v", err)
	}
	peer.Close()
	if g, err := peer.BlobWork(ctx); err == nil {
		g.Close()
		t.Fatal("closed owner admitted blob work")
	}
}

func TestInterruptedRotationAndCancellation(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "master.key.rotating"), []byte("pending"), 0600); err != nil {
		t.Fatal(err)
	}
	if o, err := Open(context.Background(), dir, false); err == nil {
		o.Close()
		t.Fatal("ordinary owner accepted incomplete rotation")
	}
	o, err := Open(context.Background(), dir, true)
	if err != nil {
		t.Fatal(err)
	}
	o.Close()
	if o.Exclusive() {
		t.Fatal("released ownership still authorizes rotation")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if g, err := o.Artifacts(ctx, true); err == nil {
		g.Close()
		t.Fatal("closed owner acquired artifact guard")
	}
}

// waitBlobGate observes the waiter owning the gate while the test owns work.
func waitBlobGate(t *testing.T, dir string) {
	t.Helper()
	until := time.Now().Add(2 * time.Second)
	for time.Now().Before(until) {
		f, err := os.OpenFile(filepath.Join(dir, ".gonetik-blob-admission.lock"), os.O_CREATE|os.O_RDWR, 0600)
		if err != nil {
			t.Fatal(err)
		}
		available, err := tryLock(f, true)
		f.Close()
		if err != nil {
			t.Fatal(err)
		}
		if !available {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("waiter never acquired admission gate")
}

func TestBlobWaiterKeepsTurn(t *testing.T) {
	for _, cancelWaiter := range []bool{false, true} {
		t.Run(fmt.Sprint(cancelWaiter), func(t *testing.T) {
			dir := t.TempDir()
			o, err := Open(context.Background(), dir, false)
			if err != nil {
				t.Fatal(err)
			}
			defer o.Close()
			held, err := o.BlobWork(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			defer held.Close()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			type result struct {
				guard *Guard
				err   error
			}
			acquired := make(chan result, 1)
			go func() { g, e := o.BlobWork(ctx); acquired <- result{g, e} }()
			// Always release any returned guard, including on a failed assertion.
			defer func() { cancel(); held.Close(); r := <-acquired; r.guard.Close() }()
			waitBlobGate(t, dir)
			if cancelWaiter {
				cancel()
				r := <-acquired
				if !errors.Is(r.err, context.Canceled) {
					r.guard.Close()
					acquired <- result{}
					t.Fatalf("waiter cancellation: %v", r.err)
				}
				acquired <- result{}
				held.Close()
			} else {
				held.Close()
				short, stop := context.WithTimeout(context.Background(), 100*time.Millisecond)
				bypass, e := o.BlobWork(short)
				stop()
				bypass.Close()
				if !errors.Is(e, context.DeadlineExceeded) {
					t.Fatalf("reentry bypassed waiter: %v", e)
				}
				r := <-acquired
				if r.err != nil {
					acquired <- result{}
					t.Fatal(r.err)
				}
				r.guard.Close()
				acquired <- result{}
			}
			next, err := o.BlobWork(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			next.Close()
		})
	}
}
