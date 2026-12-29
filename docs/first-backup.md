# Back up your first RouterOS device

Start with one RouterOS 7 lab router you administer. By the end, you will have
a readable configuration snapshot and a nightly job for that router. The
screenshots use a simulated router called `edge-lab`. Replace the example
addresses with yours. You can keep the example name.

## 1. Sign in and prepare the host

Follow the [Community installation guide](../README.md#install-a-ready-made-release)
on a fresh host. Use the HTTPS address printed at the end of the wizard.
Check the certificate fingerprint against the installer console before trusting
the certificate. If your browser blocks a self-signed certificate, see
[HTTPS and first login](../README.md#https-and-first-login).

Sign in with the administrator you created. Scan the enrollment code with a
time-based one-time password (TOTP) app and enter the current code. Save the
one-time recovery codes somewhere private, separate from the Gonetik host.

You should now see **Dashboard**. Open **Settings → Backup storage & retention**
and review available storage and retention before you start collecting backups.
Keep a trusted WinBox or console session open on the lab router during setup.

## 2. Prepare the router for SSH

Check these settings from your trusted router session.

- In **IP → Services**, check that SSH is enabled and note its port. The allowed
  addresses must include the source IP the router sees for Gonetik.
- Check the router's input firewall rules for that source and TCP port.
  Keep access restricted to your management network. The setup script leaves
  the SSH service and firewall rules alone.
- Check that SSH password authentication is already set to `yes-if-no-key`
  or `no`. If it differs, consult the router administrator before proceeding.
  A global change could lock out other accounts.
- Record the SSH host key fingerprint from the router's **IP → SSH** settings.
  Check that the address and port lead to this router before first contact.
  Gonetik pins the first key it receives.

## 3. Add one device

Open **Devices → Add device**. Enter `edge-lab` as **Name**, the router's
management address and the SSH port you checked. Leave tags and groups empty
for this example.

Choose a new dedicated username. Keep `gonetik-backup` if that name is unused.
Select **Generate SSH key for a new RouterOS 7 Gonetik account**, leave both
password and private key empty, and click **Add**.

![Add device with edge-lab at the example address 192.0.2.1 and SSH key generation selected](images/add-device.png)

The **Provision for Gonetik** page should open. You can return to it from the
device page. Adding the device alone does not create the account on RouterOS.

## 4. Authorize the account and check the connection

**Review the permissions before running the script.** The generated account
supports configuration exports and binary backups. It receives
`ssh,read,write,sensitive,policy,test,ftp`, including permission to manage
users and access sensitive data. Treat it as privileged. File transfers use
SFTP over SSH. You can leave the FTP service disabled.

1. Leave **Allow RouterOS and RouterBOARD updates, including reboot** unchecked.
2. Set **Gonetik source CIDR** to the source address as seen by the router.
   For one IPv4 host use a prefix such as `192.0.2.10/32`. For one IPv6 host
   use `/128`. Check the suggested value if traffic crosses a VPN or NAT.
3. Click **Generate script**. Read the script, then use **Copy script** and
   run it once in the trusted RouterOS terminal. If it stops, inspect the
   message before retrying. Never delete a working account to clear a conflict.
4. Choose **Back to device → Refresh device facts**. Check that the router
   shows **up** and that **RouterOS** and **Board** match the intended device.
   Have the host administrator compare the first pinned fingerprint in the
   Gonetik service journal with the one recorded on the router before continuing.
   Stop if they differ.

## 5. Take a plain configuration snapshot

On the device page click **Create config backup** and confirm the router.
A queued run still needs to finish. Open **Tasks → Jobs → Recent runs** and
look for `config_backup` on `edge-lab`. Choose **Details** if the run fails.

After **succeeded**, open the device and select **Snapshots**. Look for a
**plain** row with reason **manual**. Use **view config** to check the export
privately. A plain export can still reveal your network layout. It omits
sensitive values and is not a complete router recovery plan.

![Device facts and a manual plain snapshot with Taken and Last checked times](images/first-backup.png)

## 6. Schedule the same check every night

Open **Tasks → Jobs → New job** and fill in these fields.

| Field | Example | Meaning |
| --- | --- | --- |
| Name | `Nightly config` | Identifies the schedule |
| Kind | `config_backup` | Creates a configuration export |
| Export mode | **Plain configuration** | Matches the manual snapshot |
| Cron | `CRON_TZ=UTC 0 2 * * *` | Every day at 02:00 UTC |
| Target devices | `edge-lab` | The exact device name |
| Target tags and groups | Leave empty | Keeps this job limited to the named device |

**Leaving every target empty selects all devices.** Additional tags or groups
expand the selection. Check the device name before clicking **Create**.
Without an explicit timezone, the schedule uses the server's timezone.

![New scheduled job for a nightly plain export of edge-lab with no groups selected](images/schedule.png)

Choose **Include sensitive configuration** only if you need those secrets
and can protect the exports. Use a separate job for that mode. Once a job
has run history its export mode is fixed.

## 7. Verify the schedule

Check that **Nightly config** is **enabled**. Click **Run now** once to test
the saved targets and export mode. This leaves the scheduled time unchanged.
Open **Details** for the new run and verify the job and device.

![An enabled nightly job and a successful config_backup run for edge-lab](images/history.png)

After the next scheduled time, look for a **new** successful run for this job.
A successful manual test alone does not prove that the scheduler ran.

If the configuration stayed the same, **Taken** can still show yesterday's
date. Check **Last checked** on the matching snapshot. Gonetik can update
that time without creating another copy. Plain and sensitive exports have
separate histories.

## If you get stuck

For a wrong IP address or SSH port, [correct the existing device](#router-connection-troubleshooting).

| Symptom | What to check |
| --- | --- |
| The browser refuses the HTTPS name | Check the name, certificate fingerprint and local trust. HSTS may prevent a browser exception. |
| The TOTP code keeps failing | Check the clocks on the authenticator and the Gonetik host. Use a fresh code. |
| SSH times out | Check the address, port, routing, SSH allowed addresses and firewall from the Gonetik host's network. |
| SSH rejects the account | Check that the script finished, the account is enabled, the public key was imported and the source prefix matches. |
| The SSH key changed | Stop and verify the new fingerprint independently through WinBox or the console. Only review a replacement if the change was expected. |
| No scheduled run appears | Check the job state, target name and server timezone. Allow a minute for schedule changes to load. |

## Router connection troubleshooting

### Correct the IP address or SSH port

Keep the existing device. Changing its address preserves its history,
credentials and pinned SSH host key. Use this procedure only for the same
router. Check the new destination independently before connecting.

Sign in as an administrator, open the router and select the pencil beside
the address in **Facts** (**Edit address**). Enter the IP address or hostname
and SSH port, then choose **Save address**. Use **Refresh device facts**
to check the connection. If the SSH identity changed, verify the new key
independently before trusting it.

For the command line, open a root shell on the machine running Gonetik. For Proxmox, open the
Gonetik container's **Console**. These examples assume the standard Linux
installation. Replace `edge-lab` with the name shown in **Devices**, which
can differ from the RouterOS identity. Replace `192.0.2.25` with the
router's management IP as reachable from Gonetik.

Use this command to change the address and keep the current SSH port.

```bash
runuser -u gonetik -- /usr/local/bin/gonetik --config /etc/gonetik/config.yaml device set-address 'edge-lab' --address 192.0.2.25
```

If the SSH port also changed, use this command instead. Replace `2222`
with the port shown in **IP → Services**.

```bash
runuser -u gonetik -- /usr/local/bin/gonetik --config /etc/gonetik/config.yaml device set-address 'edge-lab' --address 192.0.2.25 --port 2222
```

The command saves the address without testing it. Check the address and
port on the device page. Select **Refresh device facts** or run this check
from the same shell.

```bash
runuser -u gonetik -- /usr/local/bin/gonetik --config /etc/gonetik/config.yaml device check 'edge-lab'
```

Check that the identity and board match the intended router. On first
contact, Gonetik saves the SSH host key even if login later fails. Look
for `host key pinned (TOFU)` in the terminal output or the service journal.
Compare its fingerprint with **IP → SSH** on the intended router through
a trusted connection before starting backups.

### If the check still fails

| Symptom | Next step |
| --- | --- |
| `runuser: failed to execute gonetik: No such file or directory` | Use the full executable path above. If it is missing, confirm you opened the Gonetik guest and check the installed service path. |
| Device not found | Copy the exact name from **Devices** and check that the command uses the service's configuration file. |
| SSH works in a shell but Gonetik times out | Compare the saved address and port with the working command. Check routing, the source address after NAT, and RouterOS SSH service and firewall restrictions. |
| Authentication failed | Check the dedicated SSH account and its public key. A successful login as a different user does not test the Gonetik account. |
| Host key mismatch | Stop. Check for a wrong destination or reassigned IP. Verify the fingerprint through a trusted console. Never reset trust just to clear the warning. |

Return to the [Community README](../README.md) or read about
[recovering an archive](community-recovery.md).
