// Package routeros is Gonetik's MikroTik RouterOS v7 driver: a thin layer
// over gotik-core's SSH client, command grammar, and parsers. Import it for
// its side effect of registering itself as "routeros".
package routeros

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"strings"

	"github.com/BlackVS/gonetik/deps/gotik-core/rosclient"
	"github.com/BlackVS/gonetik/deps/gotik-core/rosparse"
	"github.com/BlackVS/gonetik/deps/gotik-core/rosrun"

	"github.com/BlackVS/gonetik/internal/driver"
	"github.com/BlackVS/gonetik/internal/rosexport"
)

func init() { driver.Register(&Driver{}) }

// Driver implements driver.Driver for RouterOS v7 over SSH.
type Driver struct {
	// Logger receives per-command audit records; nil means slog.Default().
	Logger *slog.Logger
}

// Name implements driver.Driver.
func (d *Driver) Name() string { return "routeros" }

// Capabilities lists what this driver implements TODAY; flags are added as
// features land, so UI/API/MCP layers never offer a dead button.
func (d *Driver) Capabilities() driver.Capability {
	return driver.CapConfigExport | driver.CapBinaryBackup | driver.CapBinaryRestore |
		driver.CapOSUpdate | driver.CapFirmwareUpgrade | managementCapabilities() | driver.CapCertificateInventory
}

// Dial opens an SSH session and proves it with one round-trip.
func (d *Driver) Dial(ctx context.Context, t driver.Target) (driver.Session, error) {
	client, err := rosclient.New(rosclient.Config{
		Host:            t.Address,
		Port:            t.Port,
		Username:        t.Username,
		Password:        t.Password,
		KeyPEM:          t.KeyPEM,
		KeyPassphrase:   t.KeyPass,
		HostKeyCallback: t.HostKeyCallback,
		SSHTimeout:      t.SSHTimeout,
		CommandTimeout:  t.CommandTimeout,
	}, d.Logger)
	if err != nil {
		return nil, err
	}
	s := &session{runner: client, client: client, closer: client, logger: d.Logger, username: t.Username}
	// Fail at Dial, not on first use: one cheap command proves transport,
	// auth, and host-key pinning all hold.
	if _, err := client.Run(ctx, "/system/identity/print"); err != nil {
		client.Close()
		return nil, fmt.Errorf("routeros dial %s: %w", t.Address, err)
	}
	return s, nil
}

type session struct {
	username string
	runner   rosrun.Runner
	// client is the concrete transport, needed for side channels (SFTP, PTY).
	// It is nil in unit tests that drive only runner; binary-backup and
	// restore require it and error clearly when absent.
	client *rosclient.Client
	closer io.Closer
	logger *slog.Logger
}

func (s *session) Close() error {
	if s.closer == nil {
		return nil
	}
	return s.closer.Close()
}

func (s *session) Run(ctx context.Context, command string) (string, error) {
	return s.runner.Run(ctx, command)
}

// Facts implements driver.Session.
func (s *session) Facts(ctx context.Context) (driver.Facts, error) {
	var f driver.Facts

	out, err := s.runner.Run(ctx, "/system/resource/print")
	if err != nil {
		return f, fmt.Errorf("resource print: %w", err)
	}
	res := rosparse.ParseKV(out)
	// "7.23.1 (stable)" -> version and channel live together; keep the bare
	// version, the channel is tracked by the update layer.
	f.OSVersion, _, _ = strings.Cut(res["version"], " ")
	f.Board = res["board-name"]
	f.Arch = res["architecture-name"]
	if up, ok := rosparse.ParseDuration(res["uptime"]); ok {
		f.Uptime = up
	}

	if out, err := s.runner.Run(ctx, "/system/identity/print"); err == nil {
		f.Identity = rosparse.ParseKV(out)["name"]
	}

	// device-mode is absent on RouterOS 6 and unreadable by some user groups;
	// leaving Mode.Known false is the honest outcome, never "not flagged".
	if m, err := s.DeviceMode(ctx); err == nil {
		f.Mode = m
	}

	// CHR and x86 installs have no RouterBOARD; a failure here is normal.
	if out, err := s.runner.Run(ctx, "/system/routerboard/print"); err == nil {
		rb := rosparse.ParseKV(out)
		f.Serial = rb["serial-number"]
		f.FirmwareCurrent, f.FirmwareUpgrade = boardVersions(rb)
		f.FirmwareUnsupported = strings.EqualFold(strings.TrimSpace(rb["routerboard"]), "no")
		if f.Board == "" {
			f.Board = rb["model"]
		}
	}
	if f.FirmwareCurrent == "" && driver.RouterOSBoardless(f.Board, f.Arch) {
		f.FirmwareUnsupported = true
	}
	return f, nil
}

// Export implements driver.ConfigExporter. sensitive=true produces a
// restore-grade export including secret values — the SSH user needs the
// "sensitive" policy for that.
func (s *session) Export(ctx context.Context, sensitive bool) (string, error) {
	cmd := "/export"
	if sensitive {
		cmd = "/export show-sensitive"
	}
	out, err := s.runner.Run(ctx, cmd)
	if err != nil {
		return "", fmt.Errorf("export: %w", err)
	}
	// RouterOS can continue exporting after a menu timeout. Never pass that
	// partial recovery point to snapshot or change-plan callers as success.
	if rosexport.HasError(out) {
		return "", fmt.Errorf("export: RouterOS reported an incomplete export")
	}
	return out, nil
}

var _ driver.ConfigExporter = (*session)(nil)
var _ driver.DeviceModer = (*session)(nil)

// DeviceMode implements driver.DeviceModer.
//
// device-mode appears in NO config export — `/system/device-mode/export` is
// empty on 7.23.1 and 7.24.2 — so this is the only way to see it, and an
// offline audit over a stored snapshot cannot judge it at all.
func (s *session) DeviceMode(ctx context.Context) (driver.DeviceMode, error) {
	out, err := s.runner.Run(ctx, "/system/device-mode/print")
	if err != nil {
		// RouterOS 6 has no device-mode. Unknown, not unflagged.
		return driver.DeviceMode{}, err
	}
	kv := rosparse.ParseKV(out)
	// Presence of `flagged`, not length of the map, is the question. RouterOS
	// only began printing every feature and restriction in 7.17 ("show all
	// features and active restrictions with print"); before that the menu
	// exists and print reports the mode alone. A map that parsed fine but
	// carries no `flagged` would otherwise yield Known=true, Flagged=false —
	// unflagged asserted from output that never said so.
	flagged, ok := kv["flagged"]
	if !ok {
		return driver.DeviceMode{}, fmt.Errorf(
			"device-mode print carried no flagged property (RouterOS before 7.17 prints only the mode)")
	}
	return driver.DeviceMode{
		Known:   true,
		Mode:    kv["mode"],
		Flagged: flagged == "yes",
		// Only read once `flagged` is present, so this is a 7.17+ print, which
		// always carries it too. The documented default is yes, so guessing
		// from an absent key would report detection as OFF on a device that
		// never said so.
		FlaggingEnabled: kv["flagging-enabled"] == "yes",
		Features:        deviceModeFeatures(kv),
	}, nil
}

// deviceModeFeatures picks the feature switches out of a device-mode print.
//
// Every remaining yes|no property is a feature, rather than a hardcoded list:
// MikroTik has added features to this menu in several releases (routerboard,
// install-any-version and partitions in 7.17 alone), and a fixed list would
// silently drop the next one — which, for a map whose purpose is to say "do
// not attempt this", means quietly claiming ignorance of a real restriction.
// Anything that is not a yes|no answer (mode, activation-timeout) is not a
// feature switch and is left out.
func deviceModeFeatures(kv map[string]string) map[string]bool {
	out := map[string]bool{}
	for k, v := range kv {
		switch k {
		case "mode", "flagged", "flagging-enabled":
			continue
		}
		switch v {
		case "yes":
			out[k] = true
		case "no":
			out[k] = false
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}
