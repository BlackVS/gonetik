package blob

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

	"github.com/BlackVS/gonetik/internal/stateaccess"
)

func TestBlobAdmissionChild(t *testing.T) {
	dir := os.Getenv("GONETIK_BLOB_ADMISSION_CHILD")
	if dir == "" {
		return
	}
	o, err := stateaccess.Open(context.Background(), dir, false)
	if err != nil {
		t.Fatal(err)
	}
	defer o.Close()
	g, err := o.BlobWork(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	fmt.Println("ready")
	io.Copy(io.Discard, os.Stdin)
}

func TestBlobReaderHonorsOtherProcess(t *testing.T) {
	s, _, _, id := ownedFixture(t)
	cmd := exec.Command(os.Args[0], "-test.run=^TestBlobAdmissionChild$")
	cmd.Env = append(os.Environ(), "GONETIK_BLOB_ADMISSION_CHILD="+filepath.Dir(s.dir))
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
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	ready := make(chan string, 1)
	go func() { line, _ := bufio.NewReader(output).ReadString('\n'); ready <- line }()
	select {
	case line := <-ready:
		if line != "ready\n" {
			t.Fatalf("child: %q", line)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("child admission timeout")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	err = s.WithContext(ctx).Get(id, io.Discard)
	cancel()
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("reader bypassed process admission: %v", err)
	}
	if err := cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	cmd.Wait()
	if err := s.Get(id, io.Discard); err != nil {
		t.Fatal("reader did not recover after holder death", err)
	}
}
