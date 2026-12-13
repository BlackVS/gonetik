# Gonetik Community v0.16.2

Config checks now recognize RouterOS management service restrictions written
as either `address` or `available-from`. The sidebar and instance settings show
the installed Community edition alongside its version.

On a fresh Linux installation, choose web upgrades in the wizard or pass
`--enable-web` in headless mode. The default is off. If interrupted during
this step, the installer waits for the helper and explains how to check its
status. Existing installations keep their settings.

Update settings offer a Community preset. Configurable repository details remain
available under Custom source in Advanced settings. Subscription is shown as
unavailable because subscription services are not implemented. Selecting a source
does not change the installed edition.

Use the Community bundle for a fresh Community installation or a supported
Community upgrade. Conversion from an existing Home, Pro or legacy full
installation to Community is not supported. Keep the separate archive recovery
key when using encrypted recovery archives.

Release downloads include signed manifests, checksums, third-party notices and
Linux amd64 and Windows amd64 binaries. The built-in service installer and updater
require Linux systemd; the Windows binary provides the supported CLI workflows.
The public source license is PolyForm Perimeter 1.0.1; dependency notices retain
their respective terms.
