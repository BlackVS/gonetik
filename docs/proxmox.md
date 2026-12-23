# Install Gonetik Community on Proxmox VE

Run this Gonetik installer in the **node shell** to create a new unprivileged
Debian 13 container. If you already have a clean VM or LXC, use the
[Linux installer inside the guest](../README.md#install-a-ready-made-release).

## Before you start

- Use a trusted amd64 Proxmox VE node with Debian 13 container support,
  Python 3, curl and a current system template list. Check the Debian 13
  standard amd64 template under **local → CT Templates → Templates**.
  Only use trusted template storage. A cached template will be reused.
- Pick a management network with DNS and outbound access to Debian mirrors
  and GitHub. Keep HTTPS private. Reserve the DHCP address or use static IPv4
  so the address on the certificate stays valid.
- Use an interactive Bash shell as root. Reserve the selected container ID
  until installation finishes. Do not migrate, edit or replace it during setup.

## Create the container

Paste this line for **Community v0.20.2**. It checks the host script against
the digest below before running it. Review [the script](../proxmox.py) first
if you wish. Stop if verification fails.

```bash
(f=$(mktemp /root/gonetik-pve.XXXXXXXX) && trap 'rm -f "$f"' EXIT && curl -qfsS --proto '=https' --max-time 60 --max-filesize 32768 https://raw.githubusercontent.com/BlackVS/gonetik/main/proxmox.py -o "$f" && echo "fc9ace8b800ba3cdbb19b55b4bb28978739ffd34c0a949ac8f805415839c9b65  $f" | sha256sum -c - && python3 -I "$f")
```

1. Press **Enter** for the next free ID, `gonetik-community`, 2 cores,
   2048 MiB RAM, an 8 GiB disk, DHCP on `vmbr0` and start at boot.
   The defaults prefer `local-lvm` for the disk and `local` for templates,
   falling back to the first active compatible storage by name.
2. Alternatively, enter **advanced** to change those settings, select a
   Linux bridge, tag a VLAN or specify an IPv4 address with prefix and gateway.
3. Check the proposed ID and network. Before typing **create**, open the
   Proxmox web interface in another tab. Under the target node, select the
   storage shown beside the disk size and open **Summary**. Check that it
   has enough free space for the requested disk. If the preview says
   **Download**, also check the template storage named before `:vztmpl/`.
   The installer checks storage compatibility but does not reserve space.
   Type **create** to download any missing template, create the container
   and start it. The installer puts an identifier in the container notes
   to check the target.
4. In the same terminal, the guest installs prerequisites, verifies the Linux
   launcher and checks the signature and digest of the Community binary.
   Review the HTTPS address in the Gonetik wizard. Type **install** and set
   the Gonetik administrator password twice. This password is for the web
   interface. Manage the guest through the node. No SSH key is required.
5. Save the HTTPS URL and certificate fingerprint. After the service checks
   succeed the installer applies your start-at-boot choice. Follow
   [HTTPS and first login](../README.md#https-and-first-login) to verify
   the certificate and enroll TOTP. Then [back up a router](first-backup.md).

## Recovery and upgrades

If creation or setup fails, inspect the ID, notes and task log in Proxmox.
The script never deletes a container. A partial installation may still be
running. Check its network and service state before deciding whether to keep it.
For an empty guest, continue inside it with the Linux installer. If Gonetik
already created files, follow [installation recovery](install.md).
Check **Options → Start at boot** after manual recovery.

Use **Settings → Instance** for signed Community updates with the default
web updater. Do not rerun the node installer for an upgrade.
