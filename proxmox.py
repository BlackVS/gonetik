"""Create one new Gonetik Community LXC from an interactive Proxmox VE shell."""
import ipaddress
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import sys
from urllib.parse import unquote

# Keep the Linux launcher and release in sync with the Community README.
VERSION = "v0.21.0"
LAUNCHER_SHA = "b7fa788dffba29113cb15fb1557e36595f0af78d2a09ef032909cbaa41baa140"
GUEST = """set -eu
umask 077
f=$(mktemp /root/gonetik.XXXXXXXX)
trap 'rm -f "$f"' EXIT
curl -qfsS --proto '=https' --max-time 60 --max-filesize 32768 \
  https://raw.githubusercontent.com/BlackVS/gonetik/main/install.py -o "$f"
echo "$1  $f" | sha256sum -c -
python3 -I "$f" "$2"
"""
NAME = r"[a-zA-Z][a-zA-Z0-9_.-]*"
TEMPLATE = r"debian-13-standard_[0-9]+(?:[.-][0-9]+)*_amd64[.]tar[.](?:zst|xz|gz)"


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def run(*args, read=False):
    result = subprocess.run(args, check=True, text=True,
                            stdout=subprocess.PIPE if read else None)
    if read:
        return result.stdout.strip()


def prompt(label, default):
    return input(f"  {label} [{default}]: ") or default


def number(label, raw, low, high):
    require(re.fullmatch(r"[1-9][0-9]{0,8}", raw) and low <= int(raw) <= high,
            f"{label} must be a whole number from {low} to {high}.")
    return raw


def network(address, gateway):
    if address == "dhcp":
        require(not gateway, "DHCP supplies its own gateway.")
        return "ip=dhcp"
    try:
        iface = ipaddress.IPv4Interface(address)
        gw = ipaddress.IPv4Address(gateway)
    except ValueError:
        raise ValueError("Use an IPv4 CIDR address and IPv4 gateway.") from None
    subnet = iface.network
    require(str(iface) == address and gw in subnet and gw != iface.ip and
            all(ip not in (subnet.network_address, subnet.broadcast_address)
                and not (ip.is_multicast or ip.is_loopback or ip.is_reserved
                         or ip.is_link_local or ip.is_unspecified or int(ip) < 2**24)
                for ip in (iface.ip, gw)), "Use distinct usable addresses on the same subnet.")
    return f"ip={address},gw={gateway}"


def storage(content, preferred, advanced):
    rows = run("pvesm", "status", "--content", content, read=True)
    names = sorted(row[0] for row in map(str.split, rows.splitlines())
                   if len(row) >= 3 and row[2] == "active" and re.fullmatch(NAME, row[0]))
    require(names, f"No active storage for {content}.")
    default = preferred if preferred in names else names[0]
    name = prompt(f"{content} storage ({', '.join(names)})", default) if advanced else default
    require(name in names, f"Choose an active {content} storage from the list.")
    return name


def plan():
    print(f"\nGonetik Community {VERSION}  /  Proxmox VE  /  Debian 13 amd64")
    print("Default uses DHCP on vmbr0. Advanced lets you choose networking and storage.")
    mode = prompt("Container setup (default/advanced)", "default")
    require(mode in ("default", "advanced"), "Choose default or advanced.")
    advanced = mode == "advanced"
    ask = prompt if advanced else lambda label, default: default
    next_id = run("pvesh", "get", "/cluster/nextid", read=True)
    cid = number("CT ID", ask("CT ID", next_id), 100, 999999999)
    hostname = ask("Hostname", "gonetik-community")
    require(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", hostname),
            "Use one lowercase hostname label of up to 63 characters.")
    cores = number("Cores", ask("CPU cores", "2"), 1, 64)
    ram = number("Memory", ask("Memory in MiB", "2048"), 1024, 65536)
    disk = number("Disk", ask("Root disk in GiB", "8"), 8, 1024)
    root = storage("rootdir", "local-lvm", advanced)
    cache = storage("vztmpl", "local", advanced)
    bridge = ask("Linux bridge", "vmbr0")
    require(re.fullmatch(NAME, bridge) and len(bridge) <= 15 and
            Path("/sys/class/net", bridge, "bridge").is_dir(),
            "Linux bridge unavailable. Check the bridge in Advanced setup.")
    tag = ask("VLAN ID or none", "none")
    vlan = "" if tag == "none" else ",tag=" + number("VLAN", tag, 1, 4094)
    address = ask("IPv4 CIDR or dhcp", "dhcp")
    gateway = "" if address == "dhcp" else input("  IPv4 gateway: ")
    net = f"name=eth0,bridge={bridge}{vlan}," + network(address, gateway)
    boot = ask("Start at host boot (yes/no)", "yes")
    require(boot in ("yes", "no"), "Choose yes or no.")

    available = run("pveam", "available", "--section", "system", read=True)
    choices = [r[1] for r in map(str.split, available.splitlines())
               if len(r) >= 2 and r[0] == "system" and re.fullmatch(TEMPLATE, r[1])]
    require(choices, "No Debian 13 standard amd64 template. Refresh the PVE template list.")
    template = max(choices, key=lambda s: tuple(map(int, re.findall("[0-9]+", s))))
    volume = f"{cache}:vztmpl/{template}"
    cached = any(row and row[0] == volume for row in
                 map(str.split, run("pveam", "list", cache, read=True).splitlines()))
    print(f"\n  New unprivileged CT {cid}  /  {hostname}  /  start at boot: {boot}")
    print(f"  {cores} cores  /  {ram} MiB RAM  /  {disk} GiB on {root}")
    print(f"  {net}\n  {'Reuse' if cached else 'Download'} {volume}")
    print("  The guest will install dependencies and open the signed Gonetik wizard.")
    print("  No container is deleted on failure. Reserve this ID until setup finishes.")
    args = ["pct", "create", cid, volume, "--unprivileged", "1", "--hostname", hostname,
            "--cores", cores, "--memory", ram, "--rootfs", f"{root}:{disk}",
            "--net0", net, "--onboot", "0", "--start", "0"]
    return cid, args, boot, [] if cached else ["pveam", "download", cache, template]


def provision():
    cid, args, boot, download = plan()
    if input("\nType create to proceed: ") != "create":
        print("Cancelled. Nothing was created.")
        return
    require(run("pvesh", "get", "/cluster/nextid", "--vmid", cid, read=True) == cid,
            "The selected CT ID is unavailable.")
    if download:
        print("[1/4] Downloading the Debian template...")
        run(*download)
    else:
        print("[1/4] Using the cached Debian template.")
    marker = "gonetik-" + secrets.token_hex(12)
    print(f"[2/4] Creating CT {cid}...")
    try:
        run(*args, "--description", marker)

        def check_target():
            config = run("pct", "config", cid, read=True).splitlines()
            # PVE stores notes as comment lines and may encode a trailing LF.
            notes = [unquote(line[13:]) for line in config if line.startswith("description: ")]
            require("unprivileged: 1" in config and notes in ([marker], [marker + "\n"]),
                    "Container identity or privilege check failed.")

        check_target()
        run("pct", "start", cid)
        print("[3/4] Waiting for the guest and installing prerequisites...")

        def guest(*cmd):
            check_target()
            run("pct", "exec", cid, "--keep-env", "0", "--", "/usr/bin/env", "-i",
                "HOME=/root", "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", *cmd)

        guest("timeout", "120", "bash", "-c",
              "until systemctl is-active --quiet multi-user.target && "
              "ip -4 route show default | grep -q '^default '; do sleep 2; done")
        guest("hostname", "-I")
        guest("apt-get", "-o", "Acquire::Retries=3", "--error-on=any", "update")
        guest("env", "DEBIAN_FRONTEND=noninteractive", "apt-get", "install", "-y",
              "--no-install-recommends", "ca-certificates", "curl", "python3", "openssl")
        print("[4/4] Guest setup. Choose the HTTPS address and set your administrator password here.")
        guest("bash", "-c", GUEST, "gonetik", LAUNCHER_SHA, VERSION)
        guest("systemctl", "is-active", "gonetik.service")
        guest("/usr/local/bin/gonetik", "--version")
        guest("/usr/local/bin/gonetik", "edition")
        if boot == "yes":
            check_target()
            run("pct", "set", cid, "--onboot", "1")
        print(f"\nCT {cid} is ready. Open the HTTPS URL printed by the wizard and enroll TOTP.")
    except (Exception, KeyboardInterrupt):
        print(f"\nSetup incomplete. Inspect CT {cid} in Proxmox before retrying. "
              "No automatic deletion. See the LXC recovery guide.", file=sys.stderr)
        raise


def main():
    os.environ["PATH"] = "/usr/sbin:/usr/bin:/sbin:/bin"
    require(len(sys.argv) == 1 and sys.stdin.isatty() and sys.stdout.isatty(),
            "Run interactively without arguments in a Proxmox VE node shell.")
    require(sys.platform == "linux" and os.geteuid() == 0 and os.uname().machine == "x86_64"
            and all(shutil.which(tool) for tool in ("pct", "pvesh", "pvesm", "pveam")),
            "Use a root shell on a Proxmox VE amd64 node.")
    provision()


if __name__ == "__main__":
    try:
        main()
    except (EOFError, KeyboardInterrupt):
        sys.exit("Setup interrupted.")
    except subprocess.CalledProcessError as error:
        sys.exit(f"{error.cmd[0]} failed (status {error.returncode}). Check the output above.")
    except (ValueError, OSError, KeyError, TypeError) as error:
        sys.exit(f"Setup stopped: {error}")
