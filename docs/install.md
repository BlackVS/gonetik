# Recover an incomplete Community installation

Use this procedure on a fresh Debian host where you started the installer.
If setup refused an existing installation, leave its service and data alone.
Check which host you are on before changing anything.

If validation failed before you confirmed installation, correct the reported
input and restart the [installation wizard](../README.md#download-verify-and-start-the-wizard).

## After confirmation

Allow the installer to finish cleanup after an interruption. Stopping and
disabling the new service can take up to 150 seconds. A power loss or forced
kill can leave it running. The installer retains files and the system account
for inspection, so another installation attempt may refuse to proceed.

As root, inspect the service and recent logs locally. Keep diagnostics private.
A missing unit is possible if setup stopped early. An inactive service gives
a nonzero status.

```sh
systemctl status gonetik --no-pager
journalctl -u gonetik --no-pager -n 80
```

Only if the failed attempt created this unit, stop it and prevent startup
at boot. Run each line separately.

```sh
systemctl disable --now gonetik
systemctl is-active gonetik
systemctl is-enabled gonetik
```

Expect `inactive` and `disabled`. Both checks return nonzero in that state.
If the service remains active or enabled, have the host administrator resolve
the failure before proceeding.

## Return to a clean host

Keep the diagnostics you need outside the guest. Restore the clean snapshot
only if discarding all changes since that snapshot is safe. Otherwise provision
a fresh guest and preserve the original for inspection. Do not delete accounts,
keys or state directories to bypass the installation checks.

Correct the original failure, then follow the [installation guide](../README.md).
Verify the service, version and edition and sign in over HTTPS.
