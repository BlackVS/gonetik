//go:build linux

package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/BlackVS/gonetik/internal/config"
	"github.com/BlackVS/gonetik/internal/selfupdate"
)

func TestCommunityUpgradeSourceFallback(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "source.json")
	for _, enabled := range []bool{false, true} {
		got, err := readUpgradeSource(dir, enabled)
		want := selfupdate.Settings{}
		if enabled {
			want = selfupdate.Settings{Kind: "github", URL: "https://github.com/BlackVS/gonetik"}
		}
		if err != nil || got != want {
			t.Fatalf("missing source: %+v %v", got, err)
		}
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Fatal("read persisted settings")
		}
	}
	if err := os.Symlink("absent", path); err != nil {
		t.Fatal(err)
	}
	if _, err := readUpgradeSource(dir, true); err == nil {
		t.Fatal("dangling link used public default")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(`{"url":"https://example.org","unexpected":true}`), 0600); err != nil {
		t.Fatal(err)
	}
	if got, err := readUpgradeSource(dir, true); err == nil || got.URL != "" {
		t.Fatal("invalid settings accepted")
	}
	want := selfupdate.Settings{Kind: "gitea", URL: "https://example.org/a/b", Token: "fixture", Revision: 3}
	data, err := json.Marshal(want)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	for _, enabled := range []bool{false, true} {
		if got, err := readUpgradeSource(dir, enabled); err != nil || got != want {
			t.Fatalf("custom source changed: %v", err)
		}
	}
}

func TestInstallFilesRefuseOverwrite(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "config.yaml")
	if err := installWrite(p, []byte("original"), 0640, os.Getuid(), os.Getgid()); err != nil {
		t.Fatal(err)
	}
	if err := installWrite(p, []byte("replaced"), 0640, os.Getuid(), os.Getgid()); err == nil {
		t.Fatal("overwrote existing file")
	}
	data, _ := os.ReadFile(p)
	if string(data) != "original" {
		t.Fatal("existing file changed")
	}
	st, _ := os.Stat(p)
	if st.Mode().Perm() != 0640 {
		t.Fatalf("mode %o", st.Mode().Perm())
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(p, link); err != nil {
		t.Fatal(err)
	}
	if err := installWrite(link, []byte("bad"), 0600, os.Getuid(), os.Getgid()); err == nil {
		t.Fatal("followed existing symlink")
	}
	d := filepath.Join(dir, "state")
	if err := installDirectory(d, 0700, os.Getuid(), os.Getgid()); err != nil {
		t.Fatal(err)
	}
	if err := installDirectory(d, 0700, os.Getuid(), os.Getgid()); err == nil {
		t.Fatal("reused existing directory")
	}
}

func TestInstallConfigAndHealth(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	o := installTestOptions()
	o.Listen = ln.Addr().String()
	_, port, _ := net.SplitHostPort(o.Listen)
	o.URL = "https://gonetik.example.test:" + port
	p, err := prepareInstall(o, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(installYAML(p)), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.API.Listen != o.Listen || cfg.API.ExternalURL != o.URL || cfg.Auth.Require2FA != "admins" {
		t.Fatal("generated configuration not loaded correctly")
	}
	pair, err := tls.X509KeyPair(p.cert, p.key)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/healthz" {
			http.NotFound(w, r)
			return
		}
		fmt.Fprint(w, "ok")
	})}
	defer srv.Close()
	go srv.Serve(tls.NewListener(ln, &tls.Config{Certificates: []tls.Certificate{pair}}))
	if err := installHealth(context.Background(), p); err != nil {
		t.Fatal(err)
	}
	p.fingerprint = strings.Repeat("0", 64)
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if err := installHealth(ctx, p); err == nil {
		t.Fatal("health accepted a different certificate")
	}
}

func TestInstallChildEnvironment(t *testing.T) {
	t.Setenv("GONETIK_DATA_DIR", "/should/not/be/used")
	t.Setenv("TEST_SECRET_SENTINEL", "do-not-inherit")
	output, err := installRun(context.Background(), nil, "/usr/bin/env")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(output, "GONETIK_") || strings.Contains(output, "TEST_SECRET_SENTINEL") {
		t.Fatal("installer child inherited caller environment")
	}
}

func TestInstallChildDiagnostics(t *testing.T) {
	const secret = "private-password-sentinel"
	for _, fail := range []bool{false, true} {
		script := "cat; printf 'private-child-diagnostic' >&2"
		if fail {
			script += "; exit 1"
		}
		output, err := installRun(context.Background(), []byte(secret), "/bin/sh", "-c", script)
		if output != "" || (err != nil) != fail {
			t.Fatalf("unexpected private child result: %q, %v", output, err)
		}
		if err != nil && (strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), "private-child-diagnostic")) {
			t.Fatal("private child output leaked")
		}
	}
	_, err := installRun(context.Background(), nil, "/bin/sh", "-c", "echo private-child-diagnostic; exit 1")
	if err == nil || strings.Contains(err.Error(), "private-child-diagnostic") {
		t.Fatal("unapproved command diagnostics exposed")
	}
	for _, tool := range []string{"/usr/sbin/useradd", "/usr/bin/systemctl", "/usr/bin/systemd-analyze"} {
		t.Run(filepath.Base(tool), func(t *testing.T) {
			if _, err := os.Stat(tool); os.IsNotExist(err) {
				t.Skip("host tool unavailable")
			}
			// An unknown option exits before any account or service operation.
			badOption := "--gonetik-invalid-" + strings.Repeat("x", 8192)
			_, err := installRun(context.Background(), nil, tool, badOption)
			if err == nil || !strings.Contains(err.Error(), "output:") || !strings.Contains(err.Error(), "gonetik-invalid") || len(err.Error()) > 5000 {
				t.Fatalf("missing or unbounded host diagnostic: %v", err)
			}
			_, err = installRun(context.Background(), []byte(secret), tool, "--"+secret)
			if err == nil || strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), "output:") {
				t.Fatalf("stdin-bearing host tool diagnostic exposed: %v", err)
			}
		})
	}
}

func TestInstallCancellationStopsChildGroup(t *testing.T) {
	pidFile := filepath.Join(t.TempDir(), "child.pid")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := installRun(ctx, nil, "/bin/sh", "-c", `sleep 30 & echo $! > "$1"; wait`, "installer-test", pidFile)
		done <- err
	}()
	deadline := time.Now().Add(5 * time.Second)
	var pid int
	for time.Now().Before(deadline) {
		b, _ := os.ReadFile(pidFile)
		pid, _ = strconv.Atoi(strings.TrimSpace(string(b)))
		if pid > 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if pid <= 0 {
		t.Fatal("child did not start")
	}
	defer syscall.Kill(pid, syscall.SIGKILL)
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("lost cancellation cause: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("child cancellation did not finish")
	}
	// A dead orphan can remain a zombie until the host's init reaps it.
	deadline = time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
		if os.IsNotExist(err) || strings.Contains(string(b), ") Z ") {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("descendant survived command cancellation")
}

func TestCommunityWebSource(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "source.json")
	if err := initializeCommunitySource(dir); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	var cfg selfupdate.Settings
	if err != nil || json.Unmarshal(raw, &cfg) != nil || cfg != (selfupdate.Settings{Kind: "github", URL: "https://github.com/BlackVS/gonetik", Revision: 1}) {
		t.Fatal("invalid default source")
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("source permissions")
	}
	for _, existing := range []string{`{"kind":"gitea","url":"https://example.org/team/app","token":"test","revision":3}`, "{"} {
		if err := os.WriteFile(path, []byte(existing), 0600); err != nil {
			t.Fatal(err)
		}
		if err := initializeCommunitySource(dir); err != nil {
			t.Fatal(err)
		}
		if err := writeUpgradeSettings(dir, cfg, os.Link); !os.IsExist(err) {
			t.Fatalf("concurrent create: %v", err)
		}
		if b, err := os.ReadFile(path); err != nil || string(b) != existing {
			t.Fatal("replaced source")
		}
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("missing", path); err != nil {
		t.Fatal(err)
	}
	if err := initializeCommunitySource(dir); err == nil {
		t.Fatal("accepted dangling symlink")
	}
	if err := initializeCommunitySource(filepath.Join(dir, "absent")); err == nil {
		t.Fatal("ignored write failure")
	}
}
