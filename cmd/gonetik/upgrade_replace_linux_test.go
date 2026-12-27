package main

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/BlackVS/gonetik/internal/selfupdate"
)

func TestUpgradeReplaceProof(t *testing.T) {
	// CI may start as root. Run the actual probes with ordinary permissions
	// and no inherited supplementary groups, even in that container.
	if os.Geteuid() == 0 {
		cmd := exec.Command("/proc/self/exe", "-test.run=^"+t.Name()+"$", "-test.v")
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 65534, Gid: 65534}}
		cmd.Dir = "/tmp"
		cmd.Env = []string{"TMPDIR=/tmp"}
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("unprivileged replacement tests: %v\n%s", err, out)
		}
		return
	}

	syncFailure := errors.New("directory sync failed")
	for _, tc := range []struct {
		name         string
		beforeRename bool
		wantContents string
	}{
		{"digest", true, "old"},
		{"rename", false, "old"},
		{"sync", false, "new"},
		{"success", false, "new"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			dst := filepath.Join(dir, "installed")
			check := dst
			if tc.name == "rename" {
				// Linux refuses to rename a regular file over a directory.
				// Keep a marker inside to check the original destination.
				if err := os.Mkdir(dst, 0700); err != nil {
					t.Fatal(err)
				}
				check = filepath.Join(dst, "marker")
			}
			if err := os.WriteFile(check, []byte("old"), 0600); err != nil {
				t.Fatal(err)
			}
			payload := []byte("new")
			c := selfupdate.Candidate{File: filepath.Join(t.TempDir(), "candidate")}
			if err := os.WriteFile(c.File, payload, 0600); err != nil {
				t.Fatal(err)
			}
			c.Artifact.Bytes = int64(len(payload))
			c.Artifact.SHA256 = fmt.Sprintf("%x", sha256.Sum256(payload))
			if tc.name == "digest" {
				c.Artifact.SHA256 = fmt.Sprintf("%x", sha256.Sum256([]byte("old")))
			}

			syncDir := syncUpgradeDirectory
			if tc.name == "sync" {
				syncDir = func(path string) error {
					if path != dir {
						t.Fatalf("sync of unexpected path %q", path)
					}
					return syncFailure
				}
			}
			before, err := replaceUpgradeBinary(t.Context(), c, dst, os.Geteuid(), os.Getegid(), syncDir)
			if before != tc.beforeRename {
				t.Fatalf("beforeRename = %t, want %t (error %v)", before, tc.beforeRename, err)
			}
			switch tc.name {
			case "digest":
				if err == nil || err.Error() != "staged release changed during replacement" {
					t.Fatalf("expected staging validation failure, got %v", err)
				}
			case "rename":
				var link *os.LinkError
				if !errors.As(err, &link) || link.Op != "rename" || link.New != dst {
					t.Fatalf("expected rename failure, got %v", err)
				}
			case "sync":
				if !errors.Is(err, syncFailure) {
					t.Fatalf("expected directory sync failure, got %v", err)
				}
			case "success":
				if err != nil {
					t.Fatal(err)
				}
			}
			if got, err := os.ReadFile(check); err != nil || string(got) != tc.wantContents {
				t.Fatalf("installed contents = %q, %v; want %q", got, err, tc.wantContents)
			}
			if entries, err := os.ReadDir(dir); err != nil || len(entries) != 1 {
				t.Fatalf("unexpected staging residue: %v, %v", entries, err)
			}
		})
	}
}
