"""Community bootstrap for Debian 13 amd64. Run the pinned command in README.md."""
import base64
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import sys
import tempfile

PUBLIC_KEY = "KseoRIbK8xfdFRgc6zgu586+t98ddOWtjlM2MyL9Iqw="
BINARY = "gonetik-community-linux-amd64"


def download(version, name, dest, limit):
    url = f"https://github.com/BlackVS/gonetik/releases/download/{version}/{name}"
    subprocess.run(["curl", "-qfsSL", "--proto", "=https", "--proto-redir", "=https",
                    "--max-time", "180", "--max-filesize", str(limit),
                    "--output", dest, url], check=True)
    if not 0 < dest.stat().st_size <= limit:
        raise ValueError(f"invalid download size for {name}")


def verified_binary(work, version):
    if not re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", version):
        raise ValueError("expected a stable release version")
    print(f"[1/3] Checking the Community {version} release signature...", flush=True)
    manifest = work / "manifest"
    signature = work / "signature"
    download(version, "gonetik-community-release.json", manifest, 1048576)
    download(version, "gonetik-community-release.json.sig", signature, 256)
    raw = manifest.read_bytes()
    # RFC 8410 SubjectPublicKeyInfo for the reviewed Ed25519 release key.
    key = work / "key.der"
    key.write_bytes(bytes.fromhex("302a300506032b6570032100") + base64.b64decode(PUBLIC_KEY, validate=True))
    message = work / "message"
    message.write_bytes(b"gonetik-release-v1\n" + raw)
    sig = base64.b64decode(signature.read_bytes().strip(), validate=True)
    if len(sig) != 64:
        raise ValueError("invalid signature length")
    signature.write_bytes(sig)
    subprocess.run(["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", key,
                    "-keyform", "DER", "-rawin", "-in", message, "-sigfile", signature],
                   check=True, stdout=subprocess.DEVNULL)
    meta = json.loads(raw)
    if (meta["schema"], meta["product"], meta["edition"], meta["version"]) != (2, "gonetik", "community", version):
        raise ValueError("unexpected release identity")
    artifact, = [item for item in meta["artifacts"] if item["os"] == "linux" and item["arch"] == "amd64"]
    size = artifact["bytes"]
    if artifact["name"] != "gonetik-linux-amd64" or type(size) is not int or not 0 < size <= 256 << 20:
        raise ValueError("unexpected binary metadata")
    print("[2/3] Downloading and verifying the Linux amd64 executable...", flush=True)
    binary = work / BINARY
    download(version, BINARY, binary, size)
    with binary.open("rb") as stream:
        if binary.stat().st_size != size or hashlib.file_digest(stream, "sha256").hexdigest() != artifact["sha256"]:
            raise ValueError("release binary checksum or length mismatch")
    binary.chmod(0o700)
    return binary


def main():
    if os.geteuid() != 0 or platform.system() != "Linux" or platform.machine() != "x86_64":
        sys.exit("Use a root shell on Debian 13 amd64.")
    if not sys.stdin.isatty() or len(sys.argv) != 2:
        sys.exit("Run the README command in an interactive terminal.")
    os.environ["PATH"] = "/usr/sbin:/usr/bin:/sbin:/bin"
    with tempfile.TemporaryDirectory(dir="/root", prefix="gonetik-install.") as tmp:
        try:
            binary = verified_binary(Path(tmp), sys.argv[1])
        except (OSError, ValueError, TypeError, KeyError, subprocess.CalledProcessError) as err:
            sys.exit(f"Download or verification failed. Installer was not started. {err}")
        print("[3/3] Release verified. Starting the installer...", flush=True)
        # The terminal delivers Ctrl+C to the entire foreground group.
        # Let the installer finish its own interruption handling.
        child = subprocess.Popen([binary, "install"])
        while True:
            try:
                return child.wait()
            except KeyboardInterrupt:
                continue


if __name__ == "__main__":
    sys.exit(main())
