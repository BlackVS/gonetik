//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const installConfig = "/etc/gonetik/config.yaml"
const installBinary = "/usr/local/bin/gonetik"
const installUnitPath = "/etc/systemd/system/gonetik.service"

var installDestinations = []string{"/etc/gonetik", "/var/lib/gonetik", "/var/lib/gonetik-external-copies", installBinary, installUnitPath}

const installUnit = `[Unit]
Description=Gonetik RouterOS fleet manager
After=network-online.target
Wants=network-online.target

[Service]
User=gonetik
Group=gonetik
ExecStart=/usr/local/bin/gonetik serve --config /etc/gonetik/config.yaml
Restart=on-failure
RestartSec=5
KillSignal=SIGINT
TimeoutStopSec=120
UMask=0077
StateDirectory=gonetik gonetik-external-copies
StateDirectoryMode=0700
NoNewPrivileges=yes
ProtectSystem=strict
ReadWritePaths=/var/lib/gonetik /var/lib/gonetik-external-copies
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
MemoryMax=768M
MemorySwapMax=128M
Environment=GOMEMLIMIT=320MiB

[Install]
WantedBy=multi-user.target
`

func installPlatform() error {
	if os.Geteuid() != 0 {
		return errors.New("installation requires root; run sudo ./gonetik-linux-amd64 install")
	}
	if _, err := os.Stat("/run/systemd/system"); err != nil {
		return errors.New("installation requires a host booted with systemd")
	}
	return nil
}

func installPreflight(p *installPlan) error {
	for _, parent := range []string{"/etc", "/etc/systemd", "/etc/systemd/system", "/var", "/var/lib", "/usr", "/usr/local", "/usr/local/bin"} {
		st, err := os.Lstat(parent)
		if err != nil {
			return err
		}
		if !st.IsDir() || st.Mode().Perm()&0022 != 0 || st.Sys().(*syscall.Stat_t).Uid != 0 {
			return fmt.Errorf("installation parent %s must be a root-owned directory, not writable by group or others", parent)
		}
	}
	for _, path := range installDestinations {
		if _, err := os.Lstat(path); err == nil {
			return fmt.Errorf("existing installation path %s; nothing was changed (install is not an upgrade or repair command)", path)
		} else if !os.IsNotExist(err) {
			return err
		}
	}
	if _, err := user.Lookup("gonetik"); err == nil {
		return errors.New("account gonetik already exists; refusing to reuse an existing installation account")
	} else {
		var unknown user.UnknownUserError
		if !errors.As(err, &unknown) {
			return err
		}
	}
	if _, err := user.LookupGroup("gonetik"); err == nil {
		return errors.New("group gonetik already exists; refusing to reuse it")
	} else {
		var unknown user.UnknownGroupError
		if !errors.As(err, &unknown) {
			return err
		}
	}
	for _, command := range []string{"/usr/sbin/useradd", "/usr/sbin/runuser", "/usr/bin/systemctl", "/usr/bin/systemd-analyze", "/usr/sbin/nologin"} {
		st, err := os.Stat(command)
		if err != nil {
			return err
		}
		if !st.Mode().IsRegular() || st.Mode().Perm()&0111 == 0 {
			return fmt.Errorf("required executable unavailable: %s", command)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	state, err := installRun(ctx, nil, "/usr/bin/systemctl", "show", "gonetik.service", "--property=LoadState", "--value")
	if err != nil {
		return err
	}
	if strings.TrimSpace(state) != "not-found" {
		return errors.New("systemd already knows gonetik.service; refusing to overwrite it")
	}
	ln, err := net.Listen("tcp", p.Listen)
	if err != nil {
		return fmt.Errorf("cannot bind requested listen address: %w", err)
	}
	return ln.Close()
}

func installRun(ctx context.Context, input []byte, executable string, args ...string) (string, error) {
	c := exec.CommandContext(ctx, executable, args...)
	// runuser can leave an initialization child behind if only its own process
	// is killed. Cancel the entire command group before cleanup can begin.
	c.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	c.Cancel = func() error {
		err := syscall.Kill(-c.Process.Pid, syscall.SIGKILL)
		if errors.Is(err, syscall.ESRCH) {
			return os.ErrProcessDone
		}
		return err
	}
	c.WaitDelay = 2 * time.Second
	// Never inherit GONETIK_* overrides, loader variables, or operator credentials.
	c.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "HOME=/", "LANG=C.UTF-8"}
	var output cappedBuffer
	c.Stdout, c.Stderr = &output, &output
	if input != nil {
		c.Stdin = bytes.NewReader(input)
		// Initialization may echo its password on failure. Do not even retain
		// that command's output, whether it succeeds or fails.
		c.Stdout, c.Stderr = io.Discard, io.Discard
	}
	if err := c.Run(); err != nil {
		if ctx.Err() != nil {
			err = ctx.Err()
		}
		failure := fmt.Errorf("%s failed: %w", filepath.Base(executable), err)
		// Only these fixed host tools may supply diagnostics. In particular,
		// runuser/application failures remain private even without stdin.
		if input == nil && (executable == "/usr/sbin/useradd" || executable == "/usr/bin/systemctl" || executable == "/usr/bin/systemd-analyze") {
			detail := strings.TrimSpace(output.String())
			if len(detail) > 4096 {
				detail = detail[:4096] + " [truncated]"
			}
			if detail != "" {
				return "", fmt.Errorf("%w; output: %q", failure, detail)
			}
		}
		return "", failure
	}
	return output.String(), nil
}

func installWrite(path string, data []byte, mode os.FileMode, uid, gid int) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err = f.Write(data); err != nil {
		return err
	}
	if err = f.Chown(uid, gid); err != nil {
		return err
	}
	if err = f.Chmod(mode); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	return f.Close()
}

func installDirectory(path string, mode os.FileMode, uid, gid int) error {
	if err := os.Mkdir(path, 0700); err != nil {
		return err
	}
	if err := os.Chown(path, uid, gid); err != nil {
		return err
	}
	return os.Chmod(path, mode)
}

func applyInstall(ctx context.Context, p *installPlan, password []byte, out io.Writer) error {
	// Keep signal handling active through both installation and optional setup.
	interrupted, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := installService(interrupted, p, password, out); err != nil {
		return err
	}
	if !p.EnableWeb {
		fmt.Fprintln(out, "To enable web upgrades later, run gonetik upgrade enable-web as root with a build containing the project verification key.")
		return nil
	}
	// Once launched, await the fixed helper even on a terminal signal. Killing
	// its client cannot undo a socket activation already submitted to systemd.
	helper, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	err := interrupted.Err()
	if err == nil {
		_, err = installRun(helper, nil, installBinary, "upgrade", "enable-web")
	}
	if interrupted.Err() != nil {
		return errors.New("Gonetik installation succeeded, but web updater setup was interrupted. Activation may have completed. Refresh upgrade status in Settings > Instance. If unavailable, retry as root with gonetik upgrade enable-web")
	}
	if err != nil {
		return fmt.Errorf("Gonetik installation succeeded, but web updater setup failed. Retry as root with gonetik upgrade enable-web: %w", err)
	}
	if defaultWebUpgrades() {
		fmt.Fprintln(out, "Web updater enabled. Check for upgrades in Settings > Instance.")
	} else {
		fmt.Fprintln(out, "Web updater enabled. Configure the release source in Settings > Instance.")
	}
	return nil
}

func installService(ctx context.Context, p *installPlan, password []byte, out io.Writer) (result error) {
	fd, err := unix.Open("/run/lock/gonetik-install.lock", unix.O_CREAT|unix.O_RDWR|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0600)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return errors.New("another installation is running")
	}
	defer unix.Flock(fd, unix.LOCK_UN)
	if err := installPreflight(p); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("installation cancelled before host changes: %w", err)
	}
	if p.TLS == "letsencrypt" {
		fmt.Fprintln(out, "Requesting a public certificate...")
		if err := requestInitialCertificate(ctx, p, issueACME); err != nil {
			return err
		}
		defer clear(p.key)
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	unitCreated := false
	defer func() {
		if result == nil {
			return
		}
		if unitCreated {
			cleanup, cancel := context.WithTimeout(context.Background(), 150*time.Second)
			defer cancel()
			if _, err := installRun(cleanup, nil, "/usr/bin/systemctl", "disable", "--now", "gonetik.service"); err != nil {
				result = fmt.Errorf("%w; could not stop/disable the new service: %v; inspect systemctl status gonetik", result, err)
			}
		}
		result = fmt.Errorf("%w; installation is incomplete. Created files and the account are retained for inspection; see docs/install.md. No existing installation was overwritten", result)
	}()
	installHeading(out, "[1/4] Creating service account and private directories...")
	if _, err := installRun(ctx, nil, "/usr/sbin/useradd", "--system", "--user-group", "--home-dir", "/var/lib/gonetik", "--shell", "/usr/sbin/nologin", "gonetik"); err != nil {
		return err
	}
	u, err := user.Lookup("gonetik")
	if err != nil {
		return err
	}
	uid, err := strconv.Atoi(u.Uid)
	if err != nil {
		return err
	}
	gid, err := strconv.Atoi(u.Gid)
	if err != nil {
		return err
	}
	for _, dir := range []struct {
		path  string
		mode  os.FileMode
		owner int
	}{
		{"/etc/gonetik", 0750, 0}, {"/etc/gonetik/tls", 0750, 0}, {"/var/lib/gonetik", 0700, uid}, {"/var/lib/gonetik-external-copies", 0700, uid},
	} {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := installDirectory(dir.path, dir.mode, dir.owner, gid); err != nil {
			return err
		}
	}
	installHeading(out, "[2/4] Installing the executable, TLS files and configuration...")
	if err := installCopyExecutable(installBinary); err != nil {
		return err
	}
	for _, file := range []struct {
		path string
		data []byte
	}{
		{"/etc/gonetik/tls/fullchain.pem", p.cert}, {"/etc/gonetik/tls/privkey.pem", p.key}, {installConfig, []byte(installYAML(p))},
	} {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := installWrite(file.path, file.data, 0640, 0, gid); err != nil {
			return err
		}
	}
	if err := installFallbackPolicy(); err != nil {
		return err
	}
	if err := saveRenewal(ctx, p, liveTLS, gid); err != nil {
		return err
	}
	installHeading(out, "[3/4] Creating the first administrator as the service account...")
	pwLine := append(append([]byte{}, password...), '\n')
	defer clear(pwLine)
	if _, err := installRun(ctx, pwLine, "/usr/sbin/runuser", "--user", "gonetik", "--", installBinary, "--config", installConfig, "user", "add", p.Admin, "--role", "admin", "--password-stdin"); err != nil {
		return err
	}
	if err := installWrite(installUnitPath, []byte(installUnit), 0644, 0, 0); err != nil {
		return err
	}
	unitCreated = true
	if _, err := installRun(ctx, nil, "/usr/bin/systemd-analyze", "verify", installUnitPath); err != nil {
		return err
	}
	if _, err := installRun(ctx, nil, "/usr/bin/systemctl", "daemon-reload"); err != nil {
		return err
	}
	installHeading(out, "[4/4] Starting Gonetik and checking HTTPS...")
	if _, err := installRun(ctx, nil, "/usr/bin/systemctl", "start", "gonetik.service"); err != nil {
		return err
	}
	if err := installHealth(ctx, p); err != nil {
		return err
	}
	if _, err := installRun(ctx, nil, "/usr/bin/systemctl", "is-active", "--quiet", "gonetik.service"); err != nil {
		return err
	}
	if _, err := installRun(ctx, nil, "/usr/bin/systemctl", "enable", "gonetik.service"); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	p.completeIssuance(out)
	printInstalledHTTPS(out, p)
	return nil
}

func requestInitialCertificate(ctx context.Context, p *installPlan, issue func(context.Context, *installPlan) error) error {
	p.allowFallback = true
	return issue(ctx, p)
}

func printInstalledHTTPS(out io.Writer, p *installPlan) {
	fmt.Fprintf(out, "Installation verified. Open %s/ui/ and sign in as %s to enroll a second factor.\n", p.URL, p.Admin)
	if p.temporary {
		fmt.Fprintln(out, fallbackWarning)
	}
	if p.TLS == "self-signed" || p.temporary {
		fmt.Fprintf(out, "Certificate SHA-256 (DER): %s\n", p.fingerprint)
		fmt.Fprintln(out, "To save the public certificate on your computer, verify the SSH host first.")
		fmt.Fprintln(out, "If SSH root access is already available, run on your computer:")
		fmt.Fprintf(out, "  ssh root@%s /usr/local/bin/gonetik tls export --sha256 %s > gonetik.crt\n", p.host, p.fingerprint)
		fmt.Fprintln(out, "Or run gonetik tls export on the host. Check the fingerprint before trusting it. Never copy the private key.")
	}
	fmt.Fprintln(out, "Service: systemctl status gonetik | Logs: journalctl -u gonetik\nNext: sign in, set up two-factor authentication and save your recovery codes.")
}

func installCopyExecutable(target string) error {
	source, err := os.Executable()
	if err != nil {
		return err
	}
	in, err := os.Open(source)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(target, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0700)
	if err != nil {
		return err
	}
	defer out.Close()
	if _, err := io.Copy(out, in); err != nil {
		return err
	}
	if err := out.Chmod(0755); err != nil {
		return err
	}
	if err := out.Sync(); err != nil {
		return err
	}
	return out.Close()
}

func installYAML(p *installPlan) string {
	return fmt.Sprintf("data_dir: /var/lib/gonetik\napi:\n  listen: %q\n  external_url: %q\n  tls_cert: /etc/gonetik/tls/fullchain.pem\n  tls_key: /etc/gonetik/tls/privkey.pem\nauth:\n  require_2fa: admins\nlog:\n  format: json\n", p.Listen, p.URL)
}

func installHealth(ctx context.Context, p *installPlan) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	host, port, _ := net.SplitHostPort(p.Listen)
	if ip := net.ParseIP(host); ip.IsUnspecified() {
		if ip.To4() != nil {
			host = "127.0.0.1"
		} else {
			host = "::1"
		}
	}
	dialer := &net.Dialer{Timeout: 2 * time.Second}
	tr := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: p.roots, ServerName: p.host},
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, "tcp", net.JoinHostPort(host, port))
		}}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 3 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	for {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.URL+"/healthz", nil)
		if err != nil {
			return err
		}
		res, err := client.Do(req)
		if err == nil {
			_, readErr := io.Copy(io.Discard, io.LimitReader(res.Body, 4096))
			res.Body.Close()
			if readErr == nil && res.StatusCode == http.StatusOK && res.TLS != nil && len(res.TLS.PeerCertificates) > 0 && fmt.Sprintf("%x", sha256.Sum256(res.TLS.PeerCertificates[0].Raw)) == p.fingerprint {
				return nil
			}
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("HTTPS health verification failed: %w; inspect journalctl -u gonetik", ctx.Err())
		case <-time.After(time.Second):
		}
	}
}

// cappedBuffer keeps the first mebibyte of a child's output and drops the rest.
type cappedBuffer struct{ bytes.Buffer }

func (b *cappedBuffer) Write(p []byte) (int, error) {
	if room := 1<<20 - b.Len(); room > 0 {
		b.Buffer.Write(p[:min(room, len(p))])
	}
	return len(p), nil
}
