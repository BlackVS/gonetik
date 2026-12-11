# Gonetik Community

Gonetik manages MikroTik RouterOS backups, local recovery, updates and security
checks. Community includes password and TOTP authentication, a web interface,
CLI, API and MCP. It requires no activation or licensing service.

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

Install on a fresh Linux systemd host with `gonetik install`. The interactive
installer supports self-signed or operator-supplied TLS certificates. It shows
the proposed configuration before applying changes. Use `gonetik install --help`
for unattended installation flags.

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
This staging tree is not a signed release or an automatic update target.

See [Community archive recovery](docs/community-recovery.md) for the independent
S3 client procedure and local recovery limits.

GitHub Actions builds and tests this public tree on Linux and Windows. Ordinary
runs retain unsigned test artifacts only. Version-tag releases require the
maintainer's release approval and protected signing environment; signed releases
appear under GitHub Releases. See the public workflow for exact build inputs.
