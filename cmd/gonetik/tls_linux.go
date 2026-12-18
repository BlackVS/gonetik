package main

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"path/filepath"

	"strings"
	"syscall"
	"time"

	"github.com/BlackVS/gonetik/internal/edition"
	"github.com/BlackVS/gonetik/internal/selfupdate"
	"github.com/BlackVS/gonetik/internal/stateaccess"
	"github.com/spf13/cobra"
	"golang.org/x/sys/unix"
)

const liveTLS = "/etc/gonetik/tls"
const tlsHistory = "/etc/gonetik/.tls-history"

func addTLSCommands(parent *cobra.Command) {
	var o installOptions
	var web bool
	c := &cobra.Command{Use: "change", Short: "Preview and confirm a replacement HTTPS certificate as root", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error { return rotateTLS(cmd, o, web, "") }}
	acmeFlags(c, &o)
	renewalCommand(parent)
	modes := "self-signed"
	if edition.Current().Name != "community" {
		modes += ", provided or letsencrypt"
	}
	c.Flags().StringVar(&o.TLS, "mode", "", modes)
	c.Flags().StringVar(&o.Cert, "cert", "", "certificate chain PEM file")
	c.Flags().StringVar(&o.Key, "key", "", "private key PEM file")
	c.Flags().StringVar(&o.CA, "ca", "", "optional private CA PEM file")
	c.Flags().BoolVar(&web, "web", false, "allow one administrator confirmation in Settings > Certificates for up to ten minutes")
	parent.AddCommand(c, &cobra.Command{Use: "rollback ID", Args: cobra.ExactArgs(1), Short: "Restore the previous certificate from a protected local copy",
		RunE: func(cmd *cobra.Command, args []string) error { return rotateTLS(cmd, installOptions{}, false, args[0]) }})
}

func tlsDirectory(path string, private bool) (int, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return 0, err
	}
	stat := info.Sys().(*syscall.Stat_t)
	if !info.IsDir() || stat.Uid != 0 || info.Mode().Perm()&0022 != 0 || private && info.Mode().Perm()&0077 != 0 {
		return 0, fmt.Errorf("unsafe TLS directory %s", path)
	}
	return int(stat.Gid), nil
}

func tlsPair(path string) (tls.Certificate, error) {
	if _, err := tlsDirectory(path, false); err != nil {
		return tls.Certificate{}, err
	}
	files, err := os.ReadDir(path)
	if len(files) == 4 {
		for _, n := range []string{"renewal.json", "renewal-mode"} {
			st, e := os.Lstat(filepath.Join(path, n))
			if e != nil || !st.Mode().IsRegular() || st.Sys().(*syscall.Stat_t).Uid != 0 || st.Mode().Perm()&0027 != 0 || n == "renewal.json" && st.Mode().Perm()&0077 != 0 || st.Size() > 8192 {
				return tls.Certificate{}, errors.New("unsafe TLS renewal metadata")
			}
		}
	} else if err != nil || len(files) != 2 {
		return tls.Certificate{}, errors.New("expected only fullchain.pem and privkey.pem in the TLS directory")
	}
	for _, name := range []string{"fullchain.pem", "privkey.pem"} {
		info, err := os.Lstat(filepath.Join(path, name))
		if err != nil || !info.Mode().IsRegular() || info.Sys().(*syscall.Stat_t).Uid != 0 || info.Mode().Perm()&0027 != 0 || info.Size() > 1<<20 {
			return tls.Certificate{}, errors.New("unexpected TLS file or permissions")
		}
	}
	return tls.LoadX509KeyPair(filepath.Join(path, "fullchain.pem"), filepath.Join(path, "privkey.pem"))
}

func tlsURL(ctx context.Context, url string) error {
	db, err := sql.Open("sqlite", "file:/var/lib/gonetik/gonetik.db?mode=ro")
	if err != nil {
		return err
	}
	defer db.Close()
	var saved string
	err = db.QueryRowContext(ctx, "SELECT public_url FROM instance_url WHERE id=1").Scan(&saved)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if saved != "" && saved != url {
		return errors.New("saved Instance URL differs from the host URL. Align them before changing HTTPS")
	}
	return nil
}

// A nil plan and nil error mean the scheduled check is not due.
func renewalPlan(o installOptions, old *installPlan, leaf *x509.Certificate, dir string, now time.Time, consent func() (bool, error)) (*installPlan, error) {
	next := &installPlan{installOptions: o, host: old.host}
	next.URL, next.Listen = old.URL, old.Listen
	next.previousTLS = old.fingerprint
	next.currentLeaf = leaf
	if e := restoreACME(next, dir); e != nil {
		return nil, fmt.Errorf("no valid automatic renewal configuration for this host: %w", e)
	}
	if next.retryTemporary && leaf.CheckSignature(leaf.SignatureAlgorithm, leaf.RawTBSCertificate, leaf.Signature) != nil {
		return nil, errors.New("expected a temporary self-signed certificate")
	}
	if o.automatic && !next.retryTemporary && leaf.NotAfter.Sub(now) > leaf.NotAfter.Sub(leaf.NotBefore)/3 {
		return nil, nil
	}
	if o.automatic && !now.Before(leaf.NotAfter) {
		enabled, err := consent()
		if err != nil {
			return nil, err
		}
		next.allowFallback = enabled
	}
	return next, nil
}

func rotateTLS(cmd *cobra.Command, o installOptions, web bool, rollback string) error {
	if cmd.Flags().Changed("config") {
		return errors.New("TLS changes require the standard installed configuration")
	}
	ctx := cmd.Context()
	if err := installPlatform(); err != nil {
		return err
	}
	if err := prepareUpgradeDirectory(); err != nil {
		return err
	}
	wait, stop := context.WithTimeout(ctx, time.Second)
	defer stop()
	guard, err := stateaccess.LockFile(wait, filepath.Join(upgradeStateDir, ".tls.lock"))
	if err != nil {
		return err
	}
	defer guard.Close()
	gid, err := tlsDirectory("/etc/gonetik", false)
	if err != nil {
		return err
	}
	current, err := tlsPair(liveTLS)
	if err != nil {
		return err
	}
	host, err := upgradeHostPlan(ctx)
	if err != nil {
		return err
	}
	if host.identity != compiledUpgradeIdentity() {
		return errors.New("use the installed Gonetik binary to change TLS")
	}
	old := host.health
	if err = tlsURL(ctx, old.URL); err != nil {
		return err
	}
	if err = os.MkdirAll(tlsHistory, 0700); err != nil {
		return err
	}
	if _, err = tlsDirectory(tlsHistory, true); err != nil {
		return err
	}
	var next *installPlan
	if o.renew {
		leaf, e := x509.ParseCertificate(current.Certificate[0])
		if e != nil {
			return e
		}
		next, err = renewalPlan(o, old, leaf, liveTLS, time.Now(), automaticFallback)
		if err != nil || next == nil {
			return err
		}
	} else if rollback != "" {
		dir := filepath.Join(tlsHistory, rollback)
		if b, e := hex.DecodeString(rollback); e != nil || len(b) != 16 {
			return errors.New("expected a rollback ID from the installation host")
		}
		if _, err = tlsDirectory(dir, true); err != nil {
			return err
		}
		expected, e := os.ReadFile(filepath.Join(dir, "active"))
		if e != nil || string(expected) != old.fingerprint {
			return errors.New("rollback does not match the installed certificate")
		}
		path := filepath.Join(dir, "pair")
		pair, e := tlsPair(path)
		if e != nil {
			return e
		}
		leaf, e := x509.ParseCertificate(pair.Certificate[0])
		if e != nil {
			return e
		}
		o = installOptions{TLS: "provided", Cert: filepath.Join(path, "fullchain.pem"), Key: filepath.Join(path, "privkey.pem")}
		next = &installPlan{installOptions: o, host: old.host, roots: x509.NewCertPool()}
		next.roots.AddCert(leaf)
		next.URL, next.Listen = old.URL, old.Listen
		next.cert, err = readInstallPEM(o.Cert)
		if err != nil {
			return err
		}
		next.key, err = readInstallPEM(o.Key)
		if err != nil {
			return err
		}
		if _, e := os.Lstat(filepath.Join(path, "renewal.json")); e == nil {
			if e = restoreACME(next, path); e != nil {
				return e
			}
		} else if !os.IsNotExist(e) {
			return e
		}
		next.fingerprint = selfupdate.TLSPreview{DER: leaf.Raw}.Info().SHA256
	} else {
		if o.TLS == "provided" && edition.Current().Name == "community" {
			return errors.New("supplied certificates require Home or Pro")
		}
		o.Admin = "admin"
		o.URL, o.Listen = old.URL, old.Listen
		next, err = prepareInstall(o, time.Now())
		if err != nil {
			return err
		}
	}
	if rollback == "" && next.TLS == "letsencrypt" {
		fmt.Fprintln(cmd.OutOrStdout(), "Requesting a public certificate via", next.challenge)
		next.previousTLS = old.fingerprint
		if err = issueACME(ctx, next); err != nil {
			return err
		}
	}
	defer clear(next.key)
	pair, err := tls.X509KeyPair(next.cert, next.key)
	if err != nil {
		return err
	}
	id := make([]byte, 16)
	if _, err = rand.Read(id); err != nil {
		return err
	}
	p := selfupdate.TLSPreview{ID: hex.EncodeToString(id), Challenge: next.challenge, Renew: o.renew, Current: old.fingerprint, URL: old.URL, DER: pair.Certificate[0], Until: time.Now().Add(10 * time.Minute)}
	if next.temporary {
		p.Challenge = ""
	}
	info := p.Info()
	leaf, err := x509.ParseCertificate(p.DER)
	if err != nil {
		return err
	}
	if err = leaf.VerifyHostname(old.host); err != nil {
		return err
	}
	if time.Now().Before(leaf.NotBefore) || !time.Now().Before(leaf.NotAfter) {
		return errors.New("the replacement certificate is not currently valid")
	}
	if leaf.NotAfter.Before(p.Until) {
		p.Until = leaf.NotAfter
	}
	if info.SHA256 == old.fingerprint {
		return errors.New("certificate is unchanged")
	}
	before := selfupdate.TLSPreview{DER: current.Certificate[0]}.Info()
	out := cmd.OutOrStdout()
	fmt.Fprintf(out, "HTTPS %s\nCurrent: %s | %q | expires %s | SHA-256 %s\nNew: %s | %q | expires %s | SHA-256 %s\n", p.URL, before.Mode, before.Names, before.Expiry, before.SHA256, info.Mode, info.Names, info.Expiry, info.SHA256)
	fmt.Fprintln(out, "Gonetik will restart. Reconnect after checking the fingerprint. ")
	if next.challenge != "" {
		fmt.Fprintln(out, "Automatic renewal via", next.challenge)
	} else {
		fmt.Fprintln(out, "Renewal is manual.")
	}
	if info.Mode == "Self-signed" {
		fmt.Fprintln(out, "Trust this public certificate on your clients. HSTS may block access by name until then.")
		if _, err = out.Write(p.PEM()); err != nil {
			return err
		}
	}
	if web {
		fmt.Fprintln(out, "Waiting up to 10 minutes. Open Settings > Certificates to download the certificate and confirm. Keep this terminal open.")
		confirmCtx, cancel := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
		defer cancel()
		if err = waitTLS(confirmCtx, p, gid); err != nil {
			return err
		}
	} else if !o.automatic {
		answer, e := installPrompt(out, "Type apply to switch HTTPS", "")
		if e != nil {
			return e
		}
		if answer != "apply" {
			return errors.New("cancelled without changing HTTPS")
		}
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	// Once confirmed, finish recovery even when the terminal disconnects.
	_, finish := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer finish()
	return next.afterActivation(out, activateTLS(out, host, next, p, gid))
}

func (p *installPlan) afterActivation(out io.Writer, activationErr error) error {
	if activationErr != nil {
		return activationErr
	}
	if p.temporary {
		return errors.New(fallbackWarning)
	}
	p.completeIssuance(out)
	return nil
}

func (p *installPlan) completeIssuance(out io.Writer) {
	if p.finishOrder != nil && p.finishOrder() != nil {
		fmt.Fprintln(out, "HTTPS is active. Inspect the private ACME directory for a retained order.")
	}
}

func waitTLS(ctx context.Context, p selfupdate.TLSPreview, gid int) error {
	// Only a root CLI holding .tls.lock can own this fixed path in /run.
	if st, err := os.Lstat(selfupdate.TLSSocket); err == nil {
		if st.Mode()&os.ModeSocket == 0 || st.Sys().(*syscall.Stat_t).Uid != 0 {
			return errors.New("unexpected confirmation socket path")
		}
		if err = os.Remove(selfupdate.TLSSocket); err != nil {
			return err
		}
	}
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: selfupdate.TLSSocket, Net: "unix"})
	if err != nil {
		return err
	}
	defer l.Close()
	if err = os.Chown(selfupdate.TLSSocket, 0, gid); err != nil {
		return err
	}
	if err = os.Chmod(selfupdate.TLSSocket, 0660); err != nil {
		return err
	}
	done := context.AfterFunc(ctx, func() { l.Close() })
	defer done()
	if err = l.SetDeadline(p.Until); err != nil {
		return err
	}
	for {
		c, e := l.AcceptUnix()
		if e != nil {
			return errors.New("confirmation window closed without changing HTTPS")
		}
		c.SetDeadline(time.Now().Add(3 * time.Second))
		var id string
		valid := json.NewDecoder(io.LimitReader(c, 256)).Decode(&id) == nil && (id == "" || id == p.ID)
		if valid {
			valid = json.NewEncoder(c).Encode(p) == nil
		}
		c.Close()
		if valid && id == p.ID {
			return nil
		}
	}
}

func printRollbackHint(out io.Writer, pair tls.Certificate, dir, id string, now time.Time) {
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil || !now.Before(leaf.NotAfter) || now.Before(leaf.NotBefore) {
		fmt.Fprintln(out, "The previous certificate is outside its validity period. Manual rollback is unavailable.")
		return
	}
	marker, err := os.ReadFile(filepath.Join(dir, "renewal-mode"))
	if err != nil && !os.IsNotExist(err) {
		return
	}
	if strings.HasSuffix(string(marker), " temporary") {
		fmt.Fprintln(out, "The temporary profile cannot be reactivated by manual rollback.")
		return
	}
	fmt.Fprintf(out, "After the switch, restore the previous certificate with gonetik tls rollback %s\n", id)
}

// Exchange both files as one directory. At every point the configured path
// contains a complete pair, including across an interrupted restart.
func lockTLSActivation(ctx context.Context, dir, maintenance string) (func(), error) {
	short, end := context.WithTimeout(ctx, time.Second)
	defer end()
	g, err := stateaccess.LockFile(short, filepath.Join(dir, ".upgrade.lock"))
	if err != nil {
		return nil, err
	}
	guard, err := maintenanceLockAt(ctx, maintenance)
	if err != nil {
		g.Close()
		return nil, err
	}
	unlock := func() {
		guard.Close()
		g.Close()
	}
	op, err := selfupdate.ReadOperation(dir)
	if !os.IsNotExist(err) && (err != nil || op.Phase != "completed" && op.Phase != "failed_before_replace") {
		unlock()
		return nil, errors.New("resolve the pending service upgrade before changing TLS")
	}
	return unlock, nil
}

func renewalSystemctl(ctx context.Context, args ...string) error {
	_, err := installRun(ctx, nil, "/usr/bin/systemctl", args...)
	return err
}

func stopReplacedTimer(ctx context.Context, out io.Writer, next *installPlan, previous string, run func(context.Context, ...string) error) {
	if next.challenge != "" {
		return
	}
	if _, err := os.Stat(filepath.Join(previous, "renewal.json")); err == nil {
		if err := run(ctx, "disable", "--now", "gonetik-renew.timer"); err != nil {
			fmt.Fprintln(out, "Renewal inactive. Check gonetik-renew.timer status.")
		}
	}
}

func activateTLS(out io.Writer, h *upgradeHost, next *installPlan, p selfupdate.TLSPreview, gid int) error {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	unlock, err := lockTLSActivation(ctx, upgradeStateDir, maintenanceLockPath)
	if err != nil {
		return err
	}
	defer unlock()
	if time.Now().After(p.Until) {
		return errors.New("certificate preview expired")
	}
	fresh, err := upgradeHostPlan(ctx)
	if err != nil {
		return err
	}
	if fresh.identity != h.identity || fresh.health.URL != p.URL || fresh.health.Listen != next.Listen || fresh.health.fingerprint != p.Current {
		return errors.New("installation changed since preview")
	}
	currentPair, err := tlsPair(liveTLS)
	if err != nil {
		return err
	}
	if err = tlsURL(ctx, p.URL); err != nil {
		return err
	}
	if err = upgradeIdle(ctx); err != nil {
		return err
	}
	dir := filepath.Join(tlsHistory, p.ID)
	path := filepath.Join(dir, "pair")
	if err = os.Mkdir(dir, 0700); err != nil {
		return err
	}
	if err = os.Mkdir(path, 0750); err != nil {
		return err
	}
	if err = os.Chown(path, 0, gid); err != nil {
		return err
	}
	if err = os.Chmod(path, 0750); err != nil {
		return err
	}
	if err = installWrite(filepath.Join(path, "fullchain.pem"), next.cert, 0640, 0, gid); err != nil {
		return err
	}
	if err = installWrite(filepath.Join(path, "privkey.pem"), next.key, 0640, 0, gid); err != nil {
		return err
	}
	if err = installWrite(filepath.Join(dir, "active"), []byte(next.fingerprint), 0600, 0, 0); err != nil {
		return err
	}
	if err = saveRenewal(ctx, next, path, gid); err != nil {
		return err
	}
	if err = syncTLS(path, dir, tlsHistory, "/etc/gonetik"); err != nil {
		return err
	}
	printRollbackHint(out, currentPair, liveTLS, p.ID, time.Now())
	if time.Now().After(p.Until) {
		return errors.New("certificate preview expired before activation")
	}
	if err = h.Stop(ctx); err != nil {
		return fmt.Errorf("could not stop Gonetik, check systemctl status gonetik: %w", err)
	}
	exchange := func() error { return unix.Renameat2(unix.AT_FDCWD, path, unix.AT_FDCWD, liveTLS, unix.RENAME_EXCHANGE) }
	switched := false
	err = func() error {
		lock, e := h.LockState(ctx)
		if e != nil {
			return e
		}
		defer lock.Close()
		if e = tlsURL(ctx, p.URL); e != nil {
			return e
		}
		if e = exchange(); e != nil {
			return e
		}
		switched = true
		return syncTLS(dir, "/etc/gonetik")
	}()
	if err == nil {
		err = h.Start(ctx)
	}
	if err == nil {
		err = installHealth(ctx, next)
	}
	if err == nil {
		stopReplacedTimer(ctx, out, next, path, renewalSystemctl)
		fmt.Fprintf(out, "Verified HTTPS at %s with certificate SHA-256 %s\n", p.URL, next.fingerprint)
		return nil
	}
	restore, finish := context.WithTimeout(context.Background(), 4*time.Minute)
	defer finish()
	if switched {
		// An already running server holds the loaded pair in memory. Put the
		// previous files back even if systemd cannot stop a failed new process.
		if e := exchange(); e != nil {
			return fmt.Errorf("activation failed (%v), rollback failed: %w. Use gonetik tls rollback %s", err, e, p.ID)
		}
		if e := syncTLS(dir, "/etc/gonetik"); e != nil {
			return fmt.Errorf("previous pair restored but sync failed: %w. Check the files and restart Gonetik", e)
		}
		if e := h.Stop(restore); e != nil {
			return fmt.Errorf("previous files restored, restart required: %w", e)
		}
	}
	if e := h.Start(restore); e != nil {
		return fmt.Errorf("activation failed (%v), previous files in place but start failed: %w", err, e)
	}
	if e := installHealth(restore, h.health); e != nil {
		return fmt.Errorf("activation failed (%v), previous files in place but HTTPS check failed: %w", err, e)
	}
	return fmt.Errorf("activation failed, previous HTTPS verified: %w", err)
}

func syncTLS(paths ...string) error {
	for _, p := range paths {
		f, err := os.Open(p)
		if err != nil {
			return err
		}
		if err = errors.Join(f.Sync(), f.Close()); err != nil {
			return err
		}
	}
	return nil
}
