# Gonetik Community

Gonetik manages MikroTik RouterOS backups, local recovery, updates and security
checks. Community includes password and TOTP authentication, a web interface,
CLI, API and MCP. It requires no activation or licensing service.

## Install a ready-made release

You do not need Go, Git or a source build. Use a fresh **Debian 13 amd64** VM
or unprivileged LXC with systemd, at least 1 GiB RAM and enough disk for your
backups (8 GiB is a useful starting point). Docker and LXC nesting are not
required. The service installer is Linux-only; the Windows release provides the
CLI. Other Linux distributions have not been qualified by this guide.

Choose the host's HTTPS name or IP address first. If using DNS, make it resolve
to this host. Allow your management clients to reach its HTTPS port and the host
to reach the routers' SSH ports. Installing Gonetik does not configure routers.
Do not use this fresh-install procedure over an existing Gonetik installation.

Before installing, take a clean VM or container snapshot. If setup stops after
confirmation, follow [Recover an incomplete installation](docs/install.md).

### Download, verify and start the wizard

Open a root shell with `su -` (or use `sudo -i` if your system has sudo). Install
the download prerequisites:

```sh
apt-get update && apt-get install -y ca-certificates curl
```

In that root shell, paste this single command, shown on several lines for
readability. It downloads the published **v0.16.2 Community** Linux/amd64 binary,
checks the pinned SHA-256 and starts the installer only if every step succeeds:

```sh
( set -eu
  umask 077
  work=$(mktemp -d /root/gonetik-install.XXXXXX)
  cd "$work"
  curl --proto '=https' --proto-redir '=https' --tlsv1.2 --fail --location \
    --output gonetik-community-linux-amd64 \
    https://github.com/BlackVS/gonetik/releases/download/v0.16.2/gonetik-community-linux-amd64
  printf '%s  %s\n' \
    a7066d3e47a9673b7e8228875c2a6a32fa2c6af1d28ba1b2c4c426d3287cca32 \
    gonetik-community-linux-amd64 | sha256sum --check --strict -
  chmod 700 gonetik-community-linux-amd64
  ./gonetik-community-linux-amd64 install
)
```

Use the hash from this reviewed project README, not a replacement supplied
beside an untrusted download. This first installation trusts the project README
and GitHub HTTPS delivery; the command checks the exact binary hash, not the
release's detached signature. The signed release manifest is available under
[GitHub Releases](https://github.com/BlackVS/gonetik/releases), and the installed
updater verifies project signatures for subsequent upgrades. Changing only the
version in the URL will deliberately fail the pinned-hash check.

The wizard asks for the public HTTPS URL, local listen IP and port, first
administrator and TLS choice. Choose either:

- **self-signed** to create a certificate locally. Your browser will require
  explicit trust for that certificate.
- **provided** to copy your PEM certificate chain and matching unencrypted PEM
  private key. Supply the full chain, leaf first. For a private CA, also provide
  its PEM trust file and configure that CA on your clients.

When prompted about web upgrades, press Enter to keep them disabled. Choose
`yes` to install the privileged local systemd helper for signed web upgrades.

Review the displayed paths and service settings, type `install`, then enter the
administrator password twice. The wizard creates the service account and private
state, starts the service and verifies HTTPS. It prints the web address when the
installation succeeds. Sign in there and enroll TOTP; Community requires a
second factor for the first administrator. No activation code is needed.

Check the installed service with:

```sh
systemctl is-enabled gonetik
systemctl is-active gonetik
gonetik --version
gonetik edition
```

Expect `enabled`, `active`, version `v0.16.2` and edition `community`. For a startup
failure, inspect `journalctl -u gonetik --no-pager -n 80`. Do not repeatedly run the
installer over partial state; it refuses an existing installation to protect it.
The downloaded binary remains in the private `/root/gonetik-install.*` directory;
the installed executable is `/usr/local/bin/gonetik`.

### Offline and unattended installation

For an offline host, transfer the same verified binary from a connected machine,
repeat the pinned hash check on the destination, then run its `install` wizard.
The host needs the system packages already installed; the wizard itself performs
no downloads or router connections.

For automation, use `gonetik install --help`: `--headless` requires explicit
`--url`, `--listen`, `--admin` and `--tls`. Preview with `--dry-run`; apply with
`--confirm --password-stdin`, supplying the administrator password through private
stdin rather than a command argument. Provided TLS also needs `--tls-cert` and
`--tls-key`, with `--tls-ca` for a private CA. The same fresh-host checks apply.

## Build from source (developers)

This source tree contains only the reviewed Community files. The inventory in
SOURCE-INVENTORY.json records their hashes and identifies first-party source
covered by LICENSE.md and NOTICE.txt. Third-party dependencies and bundled
assets retain their own notices. This is source-available software under
PolyForm Perimeter 1.0.1, not an OSI open-source license.

Build with Go 1.26 on Linux/amd64 or Windows/amd64. Go downloads the pinned
public dependencies from go.mod and verifies them against go.sum. No private
checkout or credentials are needed. The selected first-party library packages
are included under deps/ as part of this module; they are not separately
hosted modules. Third-party Go source is not committed to this repository.

```sh
go build -mod=readonly -o gonetik ./cmd/gonetik
go test -mod=readonly ./...
./gonetik edition
./gonetik licenses
```

## Recovery and edition boundaries

Downloaded portable archives can be decrypted and imported with
`gonetik backup recover`; signed whole-service archives can be verified and
staged with `gonetik instance archive`. Obtain encrypted objects with an
independent S3 client when the built-in storage module is unavailable. Preserve
the exact object version, recovery identity and trusted whole-service signing
key outside the lost host. A portable archive has no producer signature.

An unavailable module cannot run retained work. Its settings, schema and history
remain for compatibility; their presence does not activate a private feature.
Do not replace a running higher edition with this binary: lower-edition
conversion needs a separately supported procedure and an available login path.
A source checkout is not a signed release or an automatic update target.

See [Community archive recovery](docs/community-recovery.md) for the independent
S3 client procedure and local recovery limits.

GitHub Actions builds and tests this public tree on Linux and Windows. Ordinary
runs retain unsigned test artifacts only. Version-tag releases require the
maintainer's release approval and protected signing environment; signed releases
appear under GitHub Releases. See the public workflow for exact build inputs.
