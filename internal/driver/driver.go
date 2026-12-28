// Package driver defines Gonetik's vendor abstraction. Each vendor driver
// registers itself by name; devices reference the driver they are managed
// with, and callers gate features on the driver's capability flags.
package driver

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

// ErrRollbackFailed marks a safe-mode apply failure where the rollback ALSO
// failed — the device may be left holding a partial change. Drivers wrap it
// with %w so callers can tell "failed but cleanly reverted" (safe to cancel
// any recovery watchdog) from "failed and possibly half-applied" (the
// watchdog's restore is the only thing left that repairs the device).
var ErrRollbackFailed = errors.New("safe-mode rollback failed")

// RouterOSBoardless identifies platforms without RouterBOARD firmware.
// A missing firmware version alone is not evidence of such a platform.
func RouterOSBoardless(name, arch string) bool {
	switch strings.ToLower(strings.TrimSpace(arch)) {
	case "x86", "x86_64":
		return true
	}
	board := strings.Fields(name)
	return len(board) > 0 && (strings.EqualFold(board[0], "chr") || strings.EqualFold(board[0], "x86"))
}

// Capability flags what a driver can do. UI, API, and MCP layers hide
// features whose capability is absent.
type Capability uint32

const (
	CapConfigExport Capability = 1 << iota
	CapBinaryBackup
	CapBinaryRestore
	CapOSUpdate
	CapFirmwareUpgrade
	CapWireGuard
	CapSafeMode
	CapCertificateInventory
)

// Has reports whether all bits of want are present.
func (c Capability) Has(want Capability) bool { return c&want == want }

// Target is everything needed to reach one device. Credential material is
// decrypted by the caller; drivers never touch the credential store.
type Target struct {
	Address  string
	Port     int
	Username string
	Password string
	KeyPEM   []byte
	KeyPass  string

	// HostKeyCallback carries the caller's pinning policy (Gonetik pins
	// per-device host keys in its database, TOFU on first connect).
	HostKeyCallback ssh.HostKeyCallback

	SSHTimeout     time.Duration
	CommandTimeout time.Duration
}

// Facts are the identity basics refreshed on every successful connect.
type Facts struct {
	OSVersion string
	Board     string
	Serial    string
	// Running RouterBOOT and the firmware bundled with the installed RouterOS.
	FirmwareCurrent     string `json:",omitempty"`
	FirmwareUpgrade     string `json:",omitempty"`
	FirmwareUnsupported bool   `json:"-"`
	Arch                string
	Identity            string
	Uptime              time.Duration
	// Mode is RouterOS's device-mode state, including whether the device has
	// been FLAGGED as compromised. It is not in any config export — verified
	// on 7.23.1 and 7.24.2, where `/system/device-mode/export` is empty — so
	// it can only be read live, which is why it rides with the facts.
	Mode DeviceMode
}

// DeviceMode is RouterOS's device-mode state.
//
// Known distinguishes "read it, not flagged" from "could not read it", which
// a bare bool cannot. RouterOS 6 has no device-mode at all, so an unknown
// state is normal rather than an error — but reporting a device as unflagged
// because the read failed would be inventing the one verdict that matters.
type DeviceMode struct {
	Known bool
	// Mode is advanced | enterprise | home.
	Mode string
	// Flagged means RouterOS detected signs of unauthorized access at
	// startup, disabled what looked malicious, and restricted the device.
	// MikroTik's guidance is to treat it as compromised: audit everything and
	// rotate credentials before clearing it.
	Flagged bool
	// FlaggingEnabled is whether the detection is switched on at all.
	FlaggingEnabled bool
	// Features is each device-mode feature and whether it is permitted:
	// scheduler, socks, fetch, pptp, l2tp, bandwidth-test, traffic-gen,
	// sniffer, ipsec, romon, proxy, hotspot, smb, email, zerotier, container,
	// install-any-version, partitions, routerboard.
	//
	// This is not a report, it is a precondition. device-mode makes a feature
	// simply refuse ("failure: not allowed by device-mode"), and the defaults
	// are restrictive by design: mode=home disables scheduler, fetch, romon
	// and most of the rest, and even mode=advanced ships with container,
	// partitions, traffic-gen, install-any-version and routerboard off. So a
	// perfectly healthy router can refuse an operation gonetik took for
	// granted — the dead-man watchdog is a `/system scheduler` entry, and on a
	// home-mode device it can never be armed. Reading the map lets gonetik say
	// which switch is off instead of reporting the refusal as a fault.
	//
	// Nil when the device did not report the features (before RouterOS 7.17
	// print carried only the mode). Absent is not "disabled": ask through
	// FeatureAllowed, which says whether it knows.
	Features map[string]bool
}

// FeatureAllowed reports whether a device-mode feature is permitted, and
// whether that could be established at all.
//
// The two are separate on purpose. "Not permitted" justifies refusing to try;
// "not known" does not, and must never collapse into it — an older device that
// cannot report its features still runs them, and treating silence as a denial
// would break every router this predates.
func (m DeviceMode) FeatureAllowed(name string) (allowed, known bool) {
	if !m.Known || m.Features == nil {
		return false, false
	}
	v, ok := m.Features[name]
	return v, ok
}

// DeviceModer reads device-mode. Optional: platforms without it return an
// error, and callers must treat that as unknown rather than as unflagged.
type DeviceModer interface {
	DeviceMode(ctx context.Context) (DeviceMode, error)
}

// UpdateInfo is the result of an update check.
type UpdateInfo struct {
	Installed string
	Latest    string
	Channel   string
	Available bool
	// FirmwareCurrent/FirmwareUpgrade are the boot firmware's running and
	// staged-upgrade versions (RouterBOOT on RouterBOARD hardware); both empty
	// on platforms without upgradable firmware (CHR, x86).
	FirmwareCurrent     string
	FirmwareUpgrade     string
	FirmwareUnsupported bool
}

// Driver is a vendor implementation. Dial opens one authenticated session;
// sessions are not safe for concurrent use across jobs (the job runner
// serializes per device).
type Driver interface {
	Name() string
	Capabilities() Capability
	Dial(ctx context.Context, t Target) (Session, error)
}

// Session is an open connection to one device. Feature interfaces beyond
// this one are discovered with type assertions, guarded by Capabilities().
type Session interface {
	io.Closer
	Facts(ctx context.Context) (Facts, error)
	Run(ctx context.Context, command string) (string, error)
}

// ConfigExporter is implemented by sessions of drivers with CapConfigExport.
type ConfigExporter interface {
	// Export returns the device's full configuration as text. If sensitive
	// is true, secret values are included (restore-grade export).
	Export(ctx context.Context, sensitive bool) (string, error)
}

// BinaryBackuper is implemented with CapBinaryBackup / CapBinaryRestore.
type BinaryBackuper interface {
	// SaveBackup creates an encrypted binary backup on the device.
	SaveBackup(ctx context.Context, name, password string) error
	PullFile(ctx context.Context, remote string, w io.Writer) error
	PushFile(ctx context.Context, r io.Reader, remote string) error
	RemoveFile(ctx context.Context, remote string) error
	// LoadBackup restores a binary backup; the device reboots.
	LoadBackup(ctx context.Context, name, password string) error
}

// WGInterface is one WireGuard server interface on a device.
type WGInterface struct {
	Name       string
	PublicKey  string
	ListenPort int
	Running    bool
	// AddressCIDR is the interface's own IP address/subnet (from /ip/address),
	// e.g. "10.10.0.1/24"; empty if none is assigned.
	AddressCIDR string
}

// WGPeer is one WireGuard peer.
type WGPeer struct {
	ID             string
	Interface      string
	PublicKey      string
	AllowedAddress string
	Comment        string
	Disabled       bool
	LastHandshake  string
}

// WireGuarder is implemented with CapWireGuard: read and manage WireGuard
// interfaces and peers. Key generation, address allocation, and client-config
// rendering are done by the caller (see gotik-core/wg); this interface is the
// device-side surface only.
type WireGuarder interface {
	WGInterfaces(ctx context.Context) ([]WGInterface, error)
	WGPeers(ctx context.Context) ([]WGPeer, error)
	WGAddPeer(ctx context.Context, iface, publicKey, allowedAddress, comment string) (id string, err error)
	WGRemovePeer(ctx context.Context, id string) error
	WGSetPeerDisabled(ctx context.Context, id string, disabled bool) error
}

// DeadMan is a device-side recovery watchdog. ArmDeadMan saves a recovery
// point on the device and schedules an automatic restore after a window using
// the device's own scheduler — so recovery happens even if a change blackholes
// the management plane entirely (no network needed). DisarmDeadMan cancels it
// once the change is confirmed good. This is the RouterOS equivalent of
// "commit confirmed".
type DeadMan interface {
	ArmDeadMan(ctx context.Context, name, password string, window time.Duration) error
	DisarmDeadMan(ctx context.Context, name string) error
}

// ConnectivityGuard reports the device's "recovery window" — the TCP
// dead-connection detection timeout that bounds how long a blackholed
// management session survives before the device tears it down on its own.
// Preview surfaces this so the operator knows the worst-case safe-mode-only
// revert time before applying; the device-side DeadMan watchdog is the fast
// path when that window is too slow, and FastRevertSafeApplier (where
// supported) shortens the window itself for the duration of an apply.
type ConnectivityGuard interface {
	RecoveryTimeout(ctx context.Context) (string, error)
}

// SafeModer is implemented with CapSafeMode: apply a batch of config commands
// inside a RouterOS safe-mode transaction. Every command lands in the
// safe-mode undo buffer; on any error — including one that severs our own
// connectivity — the whole batch is reverted. On success it commits.
type SafeModer interface {
	SafeApply(ctx context.Context, lines []string) error
}

// FastRevertSafeApplier is an optional refinement of SafeModer: it applies
// the same way, but temporarily lowers the device's ConnectivityGuard
// recovery window for the duration of the transaction, so a change that
// blackholes the management link is caught by the device's own safe-mode
// dead-session detection in seconds rather than minutes. The lowered window
// is set as part of the same safe-mode transaction, so any rollback — ours,
// on a later command failing, or the device's own dead-session revert —
// restores the original value automatically; on success, the original value
// is restored with a best-effort follow-up command. Callers should prefer
// this over SafeApply when a session implements it.
type FastRevertSafeApplier interface {
	SafeApplyFastRevert(ctx context.Context, lines []string) error
}

// Updater is implemented with CapOSUpdate.
type Updater interface {
	CheckUpdate(ctx context.Context, channel string) (UpdateInfo, error)
	// DownloadInstall downloads and installs the pending update; the device
	// reboots.
	DownloadInstall(ctx context.Context) error
	// UpgradeFirmware upgrades the boot firmware; takes effect on reboot.
	UpgradeFirmware(ctx context.Context) error
}

// UpdateStateReader reads installed version and configured channel without
// selecting another channel or contacting the vendor update service.
type UpdateStateReader interface {
	ReadUpdateState(context.Context) (UpdateInfo, error)
}

// FirmwareReader reads boot firmware without checking or changing a release chain.
type FirmwareReader interface {
	FirmwareStatus(context.Context) (FirmwareStatus, error)
}

// RebootPermissionReader reads the authenticated account's permission without
// attempting a reboot. An error is unknown, never permission to reboot.
type RebootPermissionReader interface {
	RebootPermitted(context.Context) (bool, error)
}

type FirmwareStatus struct {
	Supported bool
	Current   string
	Available string
}

// Rebooter is implemented by sessions that can reboot the device on demand —
// used to activate a staged firmware upgrade (CapFirmwareUpgrade). The
// dropped connection is the expected signal; callers wait for the device to
// return.
type Rebooter interface {
	Reboot(ctx context.Context) error
}

var (
	regMu    sync.RWMutex
	registry = map[string]Driver{}
)

// Register makes a driver available under its Name. It panics on duplicate
// registration — that is always a programming error.
func Register(d Driver) {
	regMu.Lock()
	defer regMu.Unlock()
	if _, dup := registry[d.Name()]; dup {
		panic("driver: duplicate registration of " + d.Name())
	}
	registry[d.Name()] = d
}

// Get returns the named driver.
func Get(name string) (Driver, error) {
	regMu.RLock()
	defer regMu.RUnlock()
	d, ok := registry[name]
	if !ok {
		return nil, fmt.Errorf("driver %q is not registered", name)
	}
	return d, nil
}

// Names lists registered drivers.
func Names() []string {
	regMu.RLock()
	defer regMu.RUnlock()
	names := make([]string, 0, len(registry))
	for n := range registry {
		names = append(names, n)
	}
	return names
}
