# Gonetik Community

Gonetik manages MikroTik RouterOS backups, local recovery, updates and security
checks. Community includes password and TOTP authentication, a web interface,
CLI, API and MCP. It requires no activation or licensing service.

[Install Community](#install-a-ready-made-release) · [Back up your first router](docs/first-backup.md) · [Build from source](#build-from-source-developers)

## Install a ready-made release

**Creating a new container on Proxmox VE?** Use the
[Gonetik LXC installer](docs/proxmox.md) from the node shell.
For an existing empty container or VM, follow the guest instructions below.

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
apt-get update && apt-get install -y ca-certificates curl python3 openssl
```

Paste this one line in the root shell for **Community v0.21.3**.

```sh
(f=$(mktemp /root/gonetik.XXXXXXXX) && trap 'rm -f "$f"' EXIT && curl -qfsS --max-time 60 --max-filesize 32768 https://raw.githubusercontent.com/BlackVS/gonetik/main/install.py -o "$f" && echo "b7fa788dffba29113cb15fb1557e36595f0af78d2a09ef032909cbaa41baa140  $f" | sha256sum -c - && python3 -I "$f" v0.21.3)
```

This command trusts the reviewed README and GitHub HTTPS. It checks the
launcher hash before running Python. The launcher verifies the project
signature, edition, version, platform, size and binary SHA-256 before starting
the wizard. On failure stop and check the current README and network access.
Never skip a failed check.

- **Default** uses a private IP address, HTTPS on port 443, the `admin`
  account and a self-signed certificate. Choose an address if several appear.
- **Advanced** lets you set a DNS name, listener and administrator. The wizard
  opens Advanced directly if it finds no suitable private IP address.
  Community automatically uses a self-signed certificate.

**Web upgrades are enabled by default on fresh Community installations.**
The installer enables a privileged local helper after HTTPS verification.
Gonetik itself runs as the `gonetik` user. If no release source is configured,
the installer selects public GitHub releases without a token. An administrator
must still confirm each upgrade in **Settings → Instance**.

To opt out, choose **Advanced** and answer **no** when asked about web
upgrades. For unattended installation, pass `--enable-web=false`.
Upgrading an existing installation preserves its updater settings.

Check the HTTPS address, administrator, certificate and service settings
before confirming. Advanced also lists the installation paths. Type `install`
and enter the administrator password twice. The wizard creates the service
account and private state, starts the service and verifies HTTPS. When setup
succeeds, keep the printed web address and certificate fingerprint handy.

### HTTPS and first login

Your browser may warn until you trust the certificate. HSTS can block
access by DNS name until then. Copy only `/etc/gonetik/tls/fullchain.pem`
via trusted SSH. Compare the certificate SHA-256 fingerprint with the
installer console before trusting it. Keep the private key on the server.

Open the printed address and sign in with the administrator password you
just set. Community requires a second factor for the first administrator.
Enroll a TOTP authenticator and save the recovery codes securely. You do
not need an activation code.

Check the installed service with:

```sh
systemctl is-enabled gonetik
systemctl is-active gonetik
gonetik --version
gonetik edition
```

Expect `enabled`, `active`, version `v0.21.3` and edition `community`. For a startup
failure, inspect `journalctl -u gonetik --no-pager -n 80`. Do not repeatedly run the
installer over partial state; it refuses an existing installation to protect it.
The launcher removes temporary downloads on normal exit. The installed
executable is `/usr/local/bin/gonetik`.

### Back up your first router

Open **Devices → Add device** to connect a lab router. Follow the
[illustrated first backup guide](docs/first-backup.md) to provision SSH,
capture a plain configuration and schedule a nightly check for one router.

[Router connection troubleshooting](docs/first-backup.md#router-connection-troubleshooting)
covers wrong addresses, SSH ports and host key warnings.

![Community device page showing the example router edge-lab and its first plain snapshot](docs/images/first-backup.png)

A successful check can reuse an unchanged snapshot. Compare **Taken** with
**Last checked** and confirm the run in **Tasks → Jobs**.

### Offline and unattended installation

For [v0.21.3 Linux amd64](https://github.com/BlackVS/gonetik/releases/download/v0.21.3/gonetik-community-linux-amd64),
the binary SHA-256 is `96e4ef6439ad8f18ae36ae97afd7bec3ca9d6c5f02839afe7f68b6f9268751b7`.
For an offline host, transfer the same verified binary from a connected machine,
repeat the pinned hash check on the destination, then run its `install` wizard.
The host needs the system packages already installed; the wizard itself performs
no downloads or router connections.

For automation, use `gonetik install --help`: `--headless` requires explicit
`--url`, `--listen`, `--admin` and `--tls`. Preview with `--dry-run`; apply with
`--confirm --password-stdin`, supplying the administrator password through private
stdin rather than a command argument. Use `--tls self-signed` for Community.
The same fresh-host checks apply.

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
