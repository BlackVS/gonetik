# Gonetik Community v0.18.0

Administrators can use **Check DoH** on a device to inspect its DNS settings,
certificate verification, clock and past DNS errors without changing the router.
**Verify DoH chain** checks the global resolver's certificate from the Gonetik
host. This does not establish which upstream server answered a router query.
Config checks flag disabled or uncertain verification in saved exports.
Run a new check to reassess older reports.

After a manual upgrade, **Refresh device facts** reads the installed RouterOS
and RouterBOARD versions. **Check now** also checks for package updates.

Diff shows which snapshots contain sensitive exports. Automatic comparisons
use the previous snapshot of the same export mode across the web UI, CLI,
API, MCP and TUI.

New self-signed certificates require a valid DNS name or a full IP address.
Ambiguous numeric names, scoped addresses and IPv4-mapped IPv6 addresses
are rejected. Existing certificates remain in place.

Use the Community bundle for a fresh Community installation or a supported
Community upgrade. Conversion from an existing Home, Pro or legacy full
installation to Community is not supported. Keep the separate archive recovery
key when using encrypted recovery archives.

Release downloads include signed manifests, checksums, third-party notices and
Linux amd64 and Windows amd64 binaries. The built-in service installer and updater
require Linux systemd. The Windows binary provides the supported CLI workflows.
The public source license is PolyForm Perimeter 1.0.1. Dependency notices retain
their respective terms.
