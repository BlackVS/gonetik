package main

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"sort"
	"strconv"
	"strings"

	"github.com/BlackVS/gonetik/internal/edition"
	"github.com/charmbracelet/x/term"
	"github.com/spf13/cobra"
)

func installHeading(out io.Writer, text string) {
	f, ok := out.(*os.File)
	if ok && term.IsTerminal(f.Fd()) && os.Getenv("NO_COLOR") == "" && os.Getenv("TERM") != "dumb" {
		text = "\033[1;36m" + text + "\033[0m"
	}
	fmt.Fprintln(out, "\n"+text)
}

func installAddresses() ([]string, error) {
	interfaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var ips []string
	for _, iface := range interfaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addresses, err := iface.Addrs()
		if err != nil {
			return nil, err
		}
		for _, a := range addresses {
			p, err := netip.ParsePrefix(a.String())
			if err != nil {
				return nil, err
			}
			ip := p.Addr().Unmap()
			if ip.IsPrivate() {
				ips = append(ips, ip.String())
			}
		}
	}
	sort.Strings(ips)
	return ips, nil
}

type installAsk func(string, string) (string, error)

func installDefault(out io.Writer, o *installOptions, ips []string, ask installAsk) error {
	if len(ips) == 0 {
		return errors.New("no private network address found; choose Advanced to set the address")
	}
	index := 0
	if len(ips) > 1 {
		fmt.Fprintln(out, "Choose the address your browser can reach:")
		for i, ip := range ips {
			fmt.Fprintf(out, "  %d. %s\n", i+1, ip)
		}
		for {
			answer, err := ask("Address number", "")
			if err != nil {
				return err
			}
			n, err := strconv.Atoi(answer)
			if err == nil && n > 0 && n <= len(ips) {
				index = n - 1
				break
			}
			fmt.Fprintf(out, "Enter a number between 1 and %d.\n", len(ips))
		}
	}
	ip := ips[index]
	o.Listen = net.JoinHostPort(ip, "443")
	o.URL = "https://" + strings.TrimSuffix(o.Listen, ":443")
	o.quick = true
	o.Admin = "admin"
	o.TLS = "self-signed"
	return nil
}

func guidedInstall(cmd *cobra.Command, o *installOptions) error {
	out := cmd.OutOrStdout()
	installHeading(out, fmt.Sprintf("Gonetik  |  %s %s  |  Fresh installation", edition.Current().Name, version))
	fmt.Fprintln(out, "No routers will be contacted. Review the plan before making changes.")
	// Preserve explicit interactive flags, including an explicit --enable-web=false.
	if cmd.Flags().NFlag() == 0 {
		ips, err := installAddresses()
		if err == nil && len(ips) > 0 {
			fmt.Fprintln(out, "\n  1  Default    Local IP, HTTPS port 443, admin, self-signed TLS")
			if o.EnableWeb {
				fmt.Fprintln(out, "                Web upgrades via GitHub (root helper). Choose Advanced to opt out.")
			} else {
				fmt.Fprintln(out, "                Web upgrades off. You can enable them later.")
			}
			fmt.Fprintln(out, "  2  Advanced   Address, port, administrator, TLS and web upgrades")
			ask := func(label, def string) (string, error) { return installPrompt(out, label, def) }
			for {
				answer, err := ask("Installation mode (1/2)", "1")
				if err != nil {
					return err
				}
				if answer == "1" {
					return installDefault(out, o, ips, ask)
				}
				if answer == "2" {
					break
				}
				fmt.Fprintln(out, "Enter 1 for Default or 2 for Advanced.")
			}
		} else {
			fmt.Fprintln(out, "No automatic address available. Set the address in Advanced.")
		}
	}
	installHeading(out, "Advanced settings")
	return installWizard(out, o)
}

func tlsCmd() *cobra.Command {
	var expected string
	c := &cobra.Command{Use: "tls", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error { return cmd.Help() }, Short: "Manage the installed HTTPS certificate"}
	export := &cobra.Command{Use: "export", Short: "Write the installer-managed public leaf certificate as PEM", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if cmd.Flags().Changed("config") {
				return errors.New("tls export reads the standard installer path only")
			}
			data, err := readInstallPEM("/etc/gonetik/tls/fullchain.pem")
			if err != nil {
				return err
			}
			return writePublicLeaf(cmd.OutOrStdout(), cmd.ErrOrStderr(), data, expected)
		}}
	export.Flags().StringVar(&expected, "sha256", "", "require the displayed DER certificate SHA-256 before writing")
	c.AddCommand(export)
	addTLSCommands(c)
	return c
}

func writePublicLeaf(out, diagnostics io.Writer, data []byte, expected string) error {
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" {
		return errors.New("expected a PEM certificate")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return err
	}
	digest := fmt.Sprintf("%x", sha256.Sum256(cert.Raw))
	if expected != "" && !strings.EqualFold(expected, digest) {
		return errors.New("certificate fingerprint mismatch; check the host console")
	}
	fmt.Fprintln(diagnostics, "Certificate SHA-256:", digest)
	return pem.Encode(out, &pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
}
