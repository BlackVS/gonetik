# Gonetik Community v0.17.0

The Linux installer now offers Default and Advanced setup. Default uses
a private IP address, HTTPS on port 443 and a self-signed certificate.
Choose Advanced to use a DNS name, change the listen address or enable
web upgrades. The Community launcher verifies the signed download
before starting the wizard.

Settings → Instance separates backups, upgrades and address settings.
Settings → Certificates shows the active certificate and lets you download
its public part. Check the SHA-256 fingerprint on the host before trusting
it. Browsers can block a DNS name protected by HSTS until trust is set up.

For a replacement, prepare a new self-signed certificate on the host
and confirm in the terminal or through a temporary administrator approval
in the web UI. The service restarts briefly and checks HTTPS. Keep the
host console available for the rollback instructions.

Existing supplied certificates remain usable after upgrading.
Fresh Community installations and new replacements use self-signed
certificates. Choose Home or Pro for new supplied certificates or
automated Let's Encrypt renewal.

Use the Community bundle for a fresh Community installation or a supported
Community upgrade. Conversion from an existing Home, Pro or legacy full
installation to Community is not supported. Keep the separate archive recovery
key when using encrypted recovery archives.

Release downloads include signed manifests, checksums, third-party notices and
Linux amd64 and Windows amd64 binaries. The built-in service installer and updater
require Linux systemd; the Windows binary provides the supported CLI workflows.
The public source license is PolyForm Perimeter 1.0.1; dependency notices retain
their respective terms.
