package main

import (
	"bufio"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/BlackVS/gonetik/internal/edition"
	"github.com/BlackVS/gonetik/deps/gosectls/selfsigned"
	"github.com/charmbracelet/x/term"
	"github.com/spf13/cobra"
)

type installOptions struct {
	challenge, zone, tokenFile               string
	acceptTerms, renew, automatic            bool
	EnableWeb, quick                         bool
	URL, Listen, Admin, TLS, Cert, Key, CA   string
	Headless, Confirm, PasswordStdin, DryRun bool
}

const fallbackWarning = "ACME issuance failed. Temporary self-signed HTTPS. Verify the fingerprint before trusting this certificate. HSTS may block access. The timer retries twice daily."

type installPlan struct {
	currentLeaf                              *x509.Certificate
	allowFallback, retryTemporary, temporary bool
	accountJSON                              []byte
	previousTLS                              string
	finishOrder                              func() error
	installOptions
	host        string
	cert, key   []byte
	roots       *x509.CertPool
	fingerprint string
}

func defaultWebUpgrades() bool {
	_, err := embeddedReleaseKey()
	return edition.Current().Name == "community" && err == nil
}

func installCmd() *cobra.Command {
	o := installOptions{}
	c := &cobra.Command{
		Use: "install", Short: "Install a fresh Linux systemd service (wizard or headless)",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if edition.Current().Name == "community" && o.TLS != "" && o.TLS != "self-signed" {
				return errors.New("use --tls self-signed in Community. Custom certificates and Let's Encrypt require Home or Pro")
			}
			if err := installPlatform(); err != nil {
				return err
			}
			if cmd.Flags().Changed("config") {
				return errors.New("install creates its own configuration; do not pass --config")
			}
			if !o.Headless {
				if !term.IsTerminal(os.Stdin.Fd()) {
					return errors.New("wizard needs a terminal; use --headless with explicit options")
				}
				if o.PasswordStdin {
					return errors.New("--password-stdin requires --headless")
				}
				if err := guidedInstall(cmd, &o); err != nil {
					return err
				}
				if !o.quick && !cmd.Flags().Changed("enable-web") {
					choice := "no"
					if o.EnableWeb {
						choice = "yes"
					}
					answer, err := installPrompt(cmd.OutOrStdout(), "Enable web upgrades with a privileged local systemd helper? (yes/no)", choice)
					if err != nil {
						return err
					}
					switch strings.ToLower(answer) {
					case "yes", "y":
						o.EnableWeb = true
					case "no", "n":
						o.EnableWeb = false
					default:
						return errors.New("answer yes or no for web upgrades")
					}
				}
			}
			if o.EnableWeb {
				if _, err := embeddedReleaseKey(); err != nil {
					return fmt.Errorf("cannot enable web upgrades: %w", err)
				}
			}
			p, err := prepareInstall(o, time.Now())
			if err != nil {
				return err
			}
			defer clear(p.key)
			if err := installPreflight(p); err != nil {
				return err
			}
			installHeading(cmd.OutOrStdout(), "Review installation")
			printInstallPlan(cmd.OutOrStdout(), p)
			if o.DryRun {
				fmt.Fprintln(cmd.OutOrStdout(), "Dry run: no host changes made.")
				return nil
			}
			if o.Headless && (!o.Confirm || !o.PasswordStdin) {
				return errors.New("headless installation requires --confirm and --password-stdin")
			}
			if !o.Confirm {
				answer, err := installPrompt(cmd.OutOrStdout(), "Create the account and files above, enable and start Gonetik? Type install to continue", "")
				if err != nil {
					return err
				}
				if answer != "install" {
					return errors.New("installation cancelled; no host changes made")
				}
			}
			password, err := installPassword(cmd.InOrStdin(), cmd.OutOrStdout(), o.Headless)
			if err != nil {
				return err
			}
			defer clear(password)
			return applyInstall(cmd.Context(), p, password, cmd.OutOrStdout())
		},
	}
	acmeFlags(c, &o)
	f := c.Flags()
	f.BoolVar(&o.EnableWeb, "enable-web", defaultWebUpgrades(), "enable the privileged local web upgrade helper after installation (use --enable-web=false to opt out)")
	f.BoolVar(&o.Headless, "headless", false, "do not prompt; require explicit options")
	f.BoolVar(&o.Confirm, "confirm", false, "approve the displayed host changes and service startup")
	f.BoolVar(&o.PasswordStdin, "password-stdin", false, "read the first administrator password from stdin (headless only)")
	f.BoolVar(&o.DryRun, "dry-run", false, "validate and show the plan without changing the host or reading a password")
	f.StringVar(&o.URL, "url", "", "public HTTPS origin, for example https://gonetik.example.com")
	f.StringVar(&o.Listen, "listen", "", "local IP:port to bind, for example 192.0.2.10:443")
	f.StringVar(&o.Admin, "admin", "", "first administrator username")
	modes := "self-signed"
	if edition.Current().Name != "community" {
		modes += ", provided or letsencrypt"
	}
	f.StringVar(&o.TLS, "tls", "", modes)
	f.StringVar(&o.Cert, "tls-cert", "", "PEM certificate chain, leaf first (provided TLS)")
	f.StringVar(&o.Key, "tls-key", "", "matching unencrypted PEM private key (provided TLS)")
	f.StringVar(&o.CA, "tls-ca", "", "optional private CA PEM file for supplied-chain validation; clients need this CA too")
	return c
}

// Read just one line without buffering ahead into a later hidden password read.
func installPrompt(out io.Writer, label, fallback string) (string, error) {
	fmt.Fprintf(out, "%s", label)
	if fallback != "" {
		fmt.Fprintf(out, " [%s]", fallback)
	}
	fmt.Fprint(out, ": ")
	var b []byte
	for len(b) <= 4096 {
		var one [1]byte
		n, err := os.Stdin.Read(one[:])
		if n == 1 {
			if one[0] == '\n' {
				s := strings.TrimSpace(string(b))
				if s == "" {
					s = fallback
				}
				return s, nil
			}
			b = append(b, one[0])
		}
		if err != nil {
			return "", err
		}
	}
	return "", errors.New("answer is too long")
}

func installWizard(out io.Writer, o *installOptions) error {
	if o.URL == "" {
		fmt.Fprintln(out, "Enter the address you will open in your browser, e.g. https://192.168.1.20")
	}
	if edition.Current().Name == "community" && o.TLS == "" {
		o.TLS = "self-signed"
		fmt.Fprintln(out, "Community uses a self-signed certificate. Custom certificates require Home or Pro.")
	}
	for _, field := range []struct {
		label    string
		value    *string
		fallback string
	}{
		{"Public HTTPS URL", &o.URL, ""}, {"Listen IP:port", &o.Listen, "0.0.0.0:443"},
		{"First administrator username", &o.Admin, "admin"}, {"TLS mode: self-signed, provided or letsencrypt", &o.TLS, "self-signed"},
	} {
		if *field.value != "" {
			continue
		}
		v, err := installPrompt(out, field.label, field.fallback)
		if err != nil {
			return err
		}
		*field.value = v
	}
	if o.TLS == "letsencrypt" {
		if err := acmeWizard(out, o); err != nil {
			return err
		}
	}
	if o.TLS == "provided" {
		for _, field := range []struct {
			label string
			value *string
		}{{"Certificate chain PEM path", &o.Cert}, {"Unencrypted private key PEM path", &o.Key}, {"Private CA PEM path (empty for system trust)", &o.CA}} {
			if *field.value != "" {
				continue
			}
			v, err := installPrompt(out, field.label, "")
			if err != nil {
				return err
			}
			*field.value = v
		}
	}
	return nil
}

func installPassword(in io.Reader, out io.Writer, headless bool) ([]byte, error) {
	var password []byte
	if headless {
		r := bufio.NewReader(io.LimitReader(in, 1026))
		line, err := r.ReadString('\n')
		if err != nil && err != io.EOF {
			return nil, errors.New("cannot read administrator password")
		}
		password = []byte(strings.TrimSuffix(strings.TrimSuffix(line, "\n"), "\r"))
	} else {
		fmt.Fprint(out, "Administrator password (hidden, at least 8 characters): ")
		var err error
		password, err = term.ReadPassword(os.Stdin.Fd())
		fmt.Fprintln(out)
		if err != nil {
			return nil, err
		}
		fmt.Fprint(out, "Repeat password (hidden): ")
		again, err := term.ReadPassword(os.Stdin.Fd())
		fmt.Fprintln(out)
		defer clear(again)
		if err != nil {
			clear(password)
			return nil, err
		}
		if string(password) != string(again) {
			clear(password)
			return nil, errors.New("passwords do not match; no host changes made")
		}
	}
	if len(password) < minPasswordLen || len(password) > 1024 || strings.ContainsAny(string(password), "\r\n\x00") {
		clear(password)
		return nil, errors.New("password must be 8–1024 bytes without newline or NUL; no host changes made")
	}
	return password, nil
}

var installAdminName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.@-]{0,63}$`)
var installDNSName = regexp.MustCompile(`^[a-zA-Z0-9](?:[a-zA-Z0-9.-]*[a-zA-Z0-9])?$`)

func prepareInstall(o installOptions, now time.Time) (*installPlan, error) {
	u, err := url.Parse(o.URL)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return nil, errors.New("--url must be an HTTPS origin with no credentials, query, fragment or path")
	}
	host := u.Hostname()
	if net.ParseIP(host) == nil && (!installDNSName.MatchString(host) || len(host) > 253 || strings.Contains(host, "..")) {
		return nil, errors.New("invalid public hostname")
	}
	listenHost, port, err := net.SplitHostPort(o.Listen)
	if err != nil {
		return nil, errors.New("--listen must be an explicit local IP:port")
	}
	if _, err := netip.ParseAddr(listenHost); err != nil {
		return nil, errors.New("--listen requires a numeric IP address")
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		return nil, errors.New("listen port must be 1–65535")
	}
	urlPort := u.Port()
	if urlPort == "" {
		urlPort = "443"
	}
	if urlPort != port {
		return nil, errors.New("URL and listen ports must match for this direct HTTPS installer")
	}
	if !installAdminName.MatchString(o.Admin) {
		return nil, errors.New("--admin must be 1–64 letters, digits, dots, underscores, @ or hyphens, starting with a letter or digit")
	}
	p := &installPlan{installOptions: o, host: host}
	p.URL = strings.TrimSuffix(o.URL, "/")
	if o.TLS != "letsencrypt" && (o.challenge != "" || o.zone != "" || o.tokenFile != "" || o.acceptTerms) {
		return nil, errors.New("ACME options require letsencrypt mode")
	}
	switch o.TLS {
	case "letsencrypt":
		if err := configureACME(p); err != nil {
			return nil, err
		}
		return p, nil
	case "self-signed":
		if o.Cert != "" || o.Key != "" || o.CA != "" {
			return nil, errors.New("self-signed TLS does not accept supplied certificate paths")
		}
		p.cert, p.key, err = installSelfSigned(host, now)
		if err != nil {
			return nil, err
		}
		p.roots = x509.NewCertPool()
		p.roots.AppendCertsFromPEM(p.cert)
	case "provided":
		if o.Cert == "" || o.Key == "" {
			return nil, errors.New("provided TLS requires --tls-cert and --tls-key")
		}
		p.cert, err = readInstallPEM(o.Cert)
		if err != nil {
			return nil, fmt.Errorf("certificate: %w", err)
		}
		p.key, err = readInstallPEM(o.Key)
		if err != nil {
			return nil, fmt.Errorf("private key: %w", err)
		}
		p.roots, err = x509.SystemCertPool()
		if err != nil {
			return nil, err
		}
		if o.CA != "" {
			ca, e := readInstallPEM(o.CA)
			if e != nil {
				return nil, e
			}
			if !p.roots.AppendCertsFromPEM(ca) {
				return nil, errors.New("CA file contains no certificates")
			}
		}
	default:
		return nil, errors.New("select self-signed TLS, or provided / letsencrypt in Home and Pro")
	}
	return verifyInstallPair(p, now)
}
func verifyInstallPair(p *installPlan, now time.Time) (*installPlan, error) {
	host := p.host
	pair, err := tls.X509KeyPair(p.cert, p.key)
	if err != nil {
		clear(p.key)
		return nil, errors.New("certificate/key pair is invalid or encrypted; provide a matching unencrypted PEM key")
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return nil, err
	}
	intermediates := x509.NewCertPool()
	for _, der := range pair.Certificate[1:] {
		c, e := x509.ParseCertificate(der)
		if e != nil {
			return nil, e
		}
		intermediates.AddCert(c)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{DNSName: host, Roots: p.roots, Intermediates: intermediates, CurrentTime: now}); err != nil {
		clear(p.key)
		return nil, fmt.Errorf("TLS hostname, validity or chain check failed: %w", err)
	}
	p.fingerprint = fmt.Sprintf("%x", sha256.Sum256(leaf.Raw))
	return p, nil
}

func readInstallPEM(path string) ([]byte, error) {
	st, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() || st.Size() > 1<<20 {
		return nil, errors.New("expected a regular PEM file of at most 1 MiB")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err = f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() || st.Size() > 1<<20 {
		return nil, errors.New("expected a regular PEM file of at most 1 MiB")
	}
	return io.ReadAll(io.LimitReader(f, (1<<20)+1))
}

func installSelfSigned(host string, now time.Time) ([]byte, []byte, error) {
	// Accept expanded IPv6 URLs while keeping the certificate identity canonical.
	if ip, err := netip.ParseAddr(host); err == nil {
		host = ip.String()
	}
	pair, err := selfsigned.Generate(host, now.AddDate(1, 0, 0).Sub(now))
	if err != nil {
		return nil, nil, fmt.Errorf("cannot create a self-signed certificate for the public hostname: %w", err)
	}
	return pair.PrivatePEM()
}

func printInstallPlan(out io.Writer, p *installPlan) {
	if p.quick {
		fmt.Fprintf(out, "  Browser       %s/ui/\n  Administrator %s (two-factor enrollment required)\n  Certificate   self-signed, valid for %s\n", p.URL, p.Admin, p.host)
		fmt.Fprintln(out, "  Creates the gonetik account and starts gonetik.service at boot.")
		fmt.Fprintln(out, "  Memory limit 768 MiB, swap limit 128 MiB.")
	} else {
		if edition.Current().Name != "community" {
			fmt.Fprintln(out, "Automatic ACME fallback is enabled for new installations. During an outage, first issuance or expiry may use temporary self-signed HTTPS. HSTS can block access until trust is restored.")
		}
		if p.TLS == "letsencrypt" {
			fmt.Fprintf(out, "Public certificate via %s with automatic renewal. HTTP-01 needs public DNS and port 80. DNS-01 uses a Cloudflare TXT record.\n", p.challenge)
		}
		fmt.Fprintf(out, "Install this executable as /usr/local/bin/gonetik\nService: gonetik.service, account: gonetik (no interactive login)\nConfiguration: /etc/gonetik/config.yaml\nTLS files: /etc/gonetik/tls/\nPrivate state: /var/lib/gonetik and /var/lib/gonetik-external-copies\nHTTPS: %s (listen %s)\nAdministrator: %s; second-factor enrollment required\nTLS: %s; certificate SHA-256: %s\nMemory limit: 768 MiB; swap limit: 128 MiB\n", p.URL, p.Listen, p.Admin, p.TLS, p.fingerprint)
	}
	if p.EnableWeb {
		fmt.Fprintln(out, "Web upgrades: install gonetik-updater.service (root) and enable gonetik-updater.socket after HTTPS verification.")
		if edition.Current().Name == "community" {
			fmt.Fprintln(out, "Default source: Gonetik Community on GitHub. An administrator must confirm each upgrade.")
		}
	} else {
		fmt.Fprintln(out, "Web upgrades: disabled.")
	}
	if p.TLS == "self-signed" {
		fmt.Fprintln(out, "Your browser may warn about this self-signed certificate.")
		fmt.Fprintln(out, "HSTS can block access by DNS name until you trust the certificate.")
	}
}
