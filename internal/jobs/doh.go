package jobs

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/driver"
)

// The router returns counts and fixed labels only. Never retrieve a resolver
// URL, a forwarder name or a log message, even for administrator sessions.
const (
	globalDoH      = `:put ([:len [/ip dns get use-doh-server]].":".[/ip dns get verify-doh-cert].":".[:len [/ip dns get servers]].":".[:len [/ip dns get dynamic-servers]])`
	globalProvider = `:local u [/ip dns get use-doh-server]; :if ([:len $u]=0) do={:put "none"} else={:if ($u~"^https://(cloudflare-dns[.]com|one[.]one[.]one[.]one)/") do={:put "cloudflare"} else={:if ($u~"^https://dns[.]google/") do={:put "google"} else={:if ($u~"^https://dns[.]quad9[.]net/") do={:put "quad9"} else={:put "other"}}}}`
	forwarderDoH   = `:local ids [/ip dns forwarders find where disabled=no]; :put [:len $ids]; :if ([:len $ids]<=64) do={:foreach i in=$ids do={:put ([:len [/ip dns forwarders get $i doh-servers]].":".[/ip dns forwarders get $i verify-doh-cert])}}`
	routerTime     = `:put [:tonsec [:timestamp]]`
	builtinTrust   = `:put [/certificate settings get builtin-trust-store]`
	defaultTrust   = `:put [/certificate settings get current-defaults]`
	logCA          = `:put [:len [/log find where topics~"dns" and message~"DoH.*no trusted CA"]]`
	logBootstrap   = `:put [:len [/log find where topics~"dns" and message~"DoH.*resolving error"]]`
	logTLS         = `:put [:len [/log find where topics~"dns" and message~"DoH.*(SSL|ssl|TLS|tls)"]]`
)

type DNSStatus string

const (
	dnsPassed  DNSStatus = "Passed"
	dnsFailed  DNSStatus = "Failed"
	dnsWarning DNSStatus = "Warning"
	dnsInfo    DNSStatus = "Info"
	dnsSkipped DNSStatus = "Skipped"
)

type DoHRow struct {
	Label, Detail string
	Status        DNSStatus
}

func (r DoHRow) Warning() bool { return r.Status == dnsWarning || r.Status == dnsFailed }

type DoHReport struct {
	CheckedAt         time.Time
	Settings, History []DoHRow
	Probes            []DoHRow
	Advice            string
	RepairPreview     bool
}

func (r DoHReport) Status() DNSStatus {
	status := dnsPassed
	for _, row := range r.Settings {
		if row.Status == dnsFailed {
			return dnsFailed
		}
		if row.Warning() {
			status = dnsWarning
		}
	}
	return status
}

// CheckDoH runs on demand. Keep these observations separate from device status
// and saved config checks. A failed optional command only affects its own row.
func (e *Engine) CheckDoH(ctx context.Context, dev domain.Device) (DoHReport, error) {
	ctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	ctx, release, err := e.claimDeviceForOp(ctx, dev.ID)
	if err != nil {
		return DoHReport{}, errors.New("Router busy. Try again after the current operation.")
	}
	defer release()
	if e.Dialer == nil {
		return DoHReport{}, errors.New("Router connection unavailable.")
	}
	s, err := e.Dialer.Dial(ctx, dev)
	if err != nil {
		return DoHReport{}, errors.New("Cannot connect. Check router access and SSH identity.")
	}
	defer s.Close()
	return readDoH(ctx, s)
}

func readDoH(ctx context.Context, s driver.Session) (DoHReport, error) {
	read := func(cmd string) string {
		if ctx.Err() != nil {
			return ""
		}
		raw, err := s.Run(ctx, cmd)
		if err != nil || len(raw) > 4096 {
			return ""
		}
		return strings.TrimSpace(raw)
	}
	var report DoHReport
	add := func(label, detail string, status DNSStatus) {
		report.Settings = append(report.Settings, DoHRow{label, detail, status})
	}
	fields := strings.Split(read(globalDoH), ":")
	if len(fields) != 4 || dohCount(fields[0]) < 0 {
		return DoHReport{}, errors.New("Cannot read DNS settings. Check router connectivity, RouterOS support and read permissions.")
	}
	if fields[0] == "0" {
		add("Global DoH", "Not configured", dnsInfo)
	} else {
		name := map[string]string{"cloudflare": "Cloudflare", "google": "Google", "quad9": "Quad9", "other": "Other endpoint"}[read(globalProvider)]
		if name == "" {
			name = "Configured · provider unknown"
		}
		add("Global DoH", name, dnsInfo)
		switch fields[1] {
		case "true", "yes":
			add("Verify certificate", "Enabled", dnsPassed)
		case "false", "no":
			add("Verify certificate", "Disabled. RouterOS is not checking the DoH server certificate.", dnsWarning)
		default:
			add("Verify certificate", "Unknown. Inspect verify-doh-cert on the router.", dnsWarning)
		}
	}
	static, dynamic := dohCount(fields[2]), dohCount(fields[3])
	switch {
	case static < 0 || dynamic < 0:
		add("Bootstrap DNS", "Server counts unavailable", dnsWarning)
	case static == 0 && dynamic == 0:
		add("Bootstrap DNS", "No DNS servers listed. A hostname may need a static DNS entry.", dnsWarning)
	default:
		add("Bootstrap DNS", fmt.Sprintf("%d configured, %d dynamic.", static, dynamic), dnsInfo)
	}
	detail, warn := dohForwarders(read(forwarderDoH))
	if warn {
		add("Forwarders", detail, dnsWarning)
	} else {
		add("Forwarders", detail, dnsInfo)
	}
	scope := read(builtinTrust)
	if scope == "default" {
		scope = read(defaultTrust)
	}
	switch {
	case !validDoHScope(scope):
		add("Built-in CA trust", "DNS and Fetch scope unavailable", dnsWarning)
	case strings.Contains(";"+scope+";", ";dns;") || scope == "all":
		if scope == "all" || strings.Contains(";"+scope+";", ";fetch;") {
			add("Built-in CA trust", "Includes DNS and Fetch.", dnsInfo)
		} else {
			add("Built-in CA trust", "Includes DNS. Fetch is not listed. Imported certificates may still provide trust.", dnsInfo)
		}
	default:
		detail := "DNS not listed. Fetch not listed."
		if strings.Contains(";"+scope+";", ";fetch;") {
			detail = "DNS not listed. Includes Fetch."
		}
		add("Built-in CA trust", detail+" Imported certificates may still provide trust.", dnsWarning)
	}
	ns, err := strconv.ParseInt(read(routerTime), 10, 64)
	if err != nil || ns <= 0 {
		add("Router clock", "Unavailable", dnsWarning)
	} else {
		offset := time.Unix(0, ns).Sub(time.Now()).Round(time.Second)
		if offset > 5*time.Minute || offset < -5*time.Minute {
			add("Router clock", fmt.Sprintf("Offset from Gonetik %s. Check time sync on both systems before diagnosing certificate validity.", offset), dnsWarning)
		} else {
			add("Router clock", fmt.Sprintf("Offset from Gonetik %s", offset), dnsPassed)
		}
	}
	for _, item := range []struct{ label, cmd string }{{"Missing trusted CA", logCA}, {"Resolver lookup errors", logBootstrap}, {"TLS errors (includes CA errors)", logTLS}} {
		n := dohCount(read(item.cmd))
		value := "Unavailable"
		if n >= 0 {
			value = strconv.Itoa(n)
		}
		report.History = append(report.History, DoHRow{item.label, value, dnsInfo})
	}
	if ctx.Err() != nil {
		return DoHReport{}, errors.New("DoH check interrupted. Try again.")
	}
	report.CheckedAt = time.Now().UTC()
	return report, nil
}

// Reject unrecognized or empty scope entries rather than interpreting an
// error response as positive evidence of a DNS trust setting.
func validDoHScope(scope string) bool {
	for _, v := range strings.Split(scope, ";") {
		switch v {
		case "fetch", "mqtt", "email", "netwatch", "container", "lora", "wiliot", "dns", "www", "reverse-proxy":
		case "all", "none":
			return v == scope
		default:
			return false
		}
	}
	return true
}

func dohCount(raw string) int {
	n, err := strconv.ParseUint(raw, 10, 31)
	if err != nil || strconv.FormatUint(n, 10) != raw {
		return -1
	}
	return int(n)
}

func dohForwarders(raw string) (string, bool) {
	lines := strings.Split(raw, "\n")
	n := dohCount(strings.TrimSpace(lines[0]))
	if n > 64 {
		return "More than 64 enabled forwarders. Check them on the router.", true
	}
	if n != len(lines)-1 {
		return "Unavailable. Check forwarder support and read permissions.", true
	}
	var configured, off, unknown int
	for _, line := range lines[1:] {
		count, verify, ok := strings.Cut(strings.TrimSpace(line), ":")
		if !ok || dohCount(count) < 0 {
			return "Incomplete forwarder response", true
		}
		if count == "0" {
			continue
		}
		configured++
		switch verify {
		case "true", "yes":
		case "false", "no":
			off++
		default:
			unknown++
		}
	}
	if configured == 0 {
		return "No enabled DoH forwarders", false
	}
	return fmt.Sprintf("%d using DoH, %d with verification off, %d unknown", configured, off, unknown), off+unknown > 0
}
