#!/usr/bin/env python3
"""Build Community from a public checkout; no private repository access."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tarfile
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parents[2]
VERSION = re.compile(r"v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)")
SHA = re.compile(r"[0-9a-f]{40}")


def run(args, cwd=None, env=None):
    return subprocess.check_output([str(a) for a in args], cwd=cwd, env=env).decode().strip()


def git(root, *args):
    return run(["git", "-c", "core.autocrlf=false", *args], cwd=root)


def write_json(path, value):
    with path.open("x", encoding="utf-8") as out:
        json.dump(value, out, indent=2)
        out.write("\n")


def sha(path):
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def snapshot(root, revision, output):
    if not SHA.fullmatch(revision) or git(root, "rev-parse", revision + "^{commit}") != revision:
        raise ValueError("source revision must be an exact commit")
    output.mkdir()
    with tempfile.TemporaryDirectory() as temp:
        archive = Path(temp) / "source.tar"
        git(root, "archive", "--format=tar", "--output=" + str(archive), revision)
        with tarfile.open(archive) as source:
            for entry in source:
                name = Path(entry.name)
                if name.is_absolute() or ".." in name.parts or entry.issym() or entry.islnk():
                    raise ValueError("unsupported source archive path")
                target = output / name
                if entry.isdir():
                    target.mkdir(parents=True, exist_ok=True)
                elif entry.isfile():
                    target.parent.mkdir(parents=True, exist_ok=True)
                    with source.extractfile(entry) as incoming, target.open("xb") as outgoing:
                        shutil.copyfileobj(incoming, outgoing)
                else:
                    raise ValueError("unsupported source archive entry")
    return git(root, "rev-parse", revision + "^{tree}")


def build(args):
    if not VERSION.fullmatch(args.version):
        raise ValueError("version must be vMAJOR.MINOR.PATCH")
    if args.edition != "community":
        raise ValueError("public builder supports Community only")
    output = args.output.absolute()
    output.mkdir(parents=True, exist_ok=False)
    work = output / "bundle"
    work.mkdir()
    with tempfile.TemporaryDirectory(prefix="gonetik-edition-") as temp:
        temp = Path(temp)
        source = temp / "source"
        tree = snapshot(args.source, args.revision, source)
        public_key = (args.public_key or source / "release-public-key.txt").read_text().strip()
        import base64
        if len(base64.b64decode(public_key, validate=True)) != 32:
            raise ValueError("invalid release verification key")
        env = dict(os.environ, GOPROXY="off", GOSUMDB="off", GOVCS="*:off", GOENV="off", GOTOOLCHAIN="local", CGO_ENABLED="0")
        for key in ("GITHUB_TOKEN", "GH_TOKEN", "COMMUNITY_SIGNING_KEY"):
            env.pop(key, None)
        env.update(GOCACHE=str(temp / "cache"), GOMODCACHE=str(temp / "modules"),
                       GOPROXY="https://proxy.golang.org", GOSUMDB="sum.golang.org",
                       GOPRIVATE="", GONOPROXY="", GONOSUMDB="", GOWORK="off", GOFLAGS="")
        flags = " ".join(["-X main.version=" + args.version, "-X main.commit=" + args.revision,
                          "-X main.sourceTree=" + tree, "-X main.releasePublicKey=" + public_key])
        for system, name in (("linux", "gonetik-linux-amd64"), ("windows", "gonetik-windows-amd64.exe")):
            env.update(GOOS=system, GOARCH="amd64")
            command = [args.go, "build", "-mod=readonly", "-trimpath", "-ldflags", flags, "-o", work / name]
            run(command + ["./cmd/gonetik"], cwd=source, env=env)
        executable = work / ("gonetik-windows-amd64.exe" if os.name == "nt" else "gonetik-linux-amd64")
        identity = json.loads(run([executable, "upgrade-identity"]))
        for field, value in {"edition": args.edition, "version": args.version, "commit": args.revision, "source_tree": tree}.items():
            if identity[field] != value:
                raise ValueError("compiled identity differs: " + field)
        (work / "THIRD_PARTY_NOTICES.txt").write_text(run([executable, "licenses"]) + "\n", encoding="utf-8")
        notes = args.notes.read_bytes()
        (work / "release-notes.txt").write_bytes(notes)
        command = [executable, "release-manifest", "--directory", work, "--release-version", args.version,
                   "--source-commit", args.revision, "--notes", work / "release-notes.txt", "--output", work / "gonetik-release.json"]
        run(command)
        (output / "verification-key.txt").write_text(public_key + "\n")
        write_json(output / "build.json", {"format": 1, "identity": identity,
                   "manifest_sha256": sha(work / "gonetik-release.json"), "public_source": True})
    return {"edition": args.edition, "version": args.version, "output": str(output), "signed": False}


def seal(args):
    output = args.output.absolute()
    work = output / "bundle"
    manifest = validate_bundle(output, args.version, args.revision)
    run([args.signer, "release-sign", "--manifest", work / "gonetik-release.json", "--key-env", args.key_env,
         "--expected-public-key", args.public_key,
         "--output", work / "gonetik-release.json.sig"])
    return package(output, manifest)


def package(output, manifest):
    work = output / "bundle"
    publish = output / "publish"
    publish.mkdir(exist_ok=False)
    edition, version = manifest["edition"], manifest["version"]
    fixed = ["gonetik-release.json", "gonetik-release.json.sig", "THIRD_PARTY_NOTICES.txt"]
    names = fixed + [item["name"] for item in manifest["artifacts"]]
    for name in names:
        remote = "gonetik-community-" + name.removeprefix("gonetik-")
        shutil.copyfile(work / name, publish / remote)
    for artifact in manifest["artifacts"]:
        name = "gonetik-" + version + "-" + edition + "-" + artifact["os"] + "-" + artifact["arch"] + "-offline.zip"
        with zipfile.ZipFile(publish / name, "x", compression=zipfile.ZIP_DEFLATED) as archive:
            for member in fixed + [artifact["name"]]:
                archive.write(work / member, arcname=member)
    checksums = "".join(sha(file) + "  " + file.name + "\n" for file in sorted(publish.iterdir()))
    (publish / "gonetik-community-SHA256SUMS").write_text(checksums)
    # The receipt stays outside the allowlisted public release assets.
    write_json(output / "sealed.json", {"version": version, "edition": edition,
        "files": {file.name: sha(file) for file in publish.iterdir()}})
    return {"edition": edition, "version": version, "publish_directory": str(publish)}



def validate_bundle(output, version, revision):
    if not VERSION.fullmatch(version) or not SHA.fullmatch(revision):
        raise ValueError("invalid release identity")
    receipt = json.loads((output / "build.json").read_text())
    work = output / "bundle"
    expected = {"gonetik-linux-amd64": "linux", "gonetik-windows-amd64.exe": "windows"}
    allowed = set(expected) | {"gonetik-release.json", "THIRD_PARTY_NOTICES.txt", "release-notes.txt"}
    if {p.name for p in work.iterdir()} != allowed or any(not p.is_file() or p.is_symlink() for p in work.iterdir()):
        raise ValueError("unexpected bundle files")
    manifest = json.loads((work / "gonetik-release.json").read_text())
    tree = git(ROOT, "rev-parse", revision + "^{tree}")
    for key, value in {"edition": "community", "version": version, "commit": revision, "source_tree": tree}.items():
        if manifest.get(key) != value or receipt["identity"].get(key) != value:
            raise ValueError("release identity differs: " + key)
    if manifest.get("schema") != 2 or manifest.get("product") != "gonetik":
        raise ValueError("invalid Community manifest")
    if sha(work / "gonetik-release.json") != receipt["manifest_sha256"]:
        raise ValueError("manifest changed after preparation")
    artifacts = manifest["artifacts"]
    if len(artifacts) != 2 or {a["name"] for a in artifacts} != set(expected):
        raise ValueError("unexpected artifacts")
    for a in artifacts:
        p = work / a["name"]
        if a["os"] != expected[a["name"]] or a["arch"] != "amd64" or p.stat().st_size != a["bytes"] or sha(p) != a["sha256"]:
            raise ValueError("artifact differs")
    return manifest


def publish(args):
    # Signing is finished before this step receives a release-write token.
    sealed = json.loads((args.output / "sealed.json").read_text())
    if sealed["edition"] != "community" or sealed["version"] != args.version or not VERSION.fullmatch(args.version):
        raise ValueError("invalid publication version")
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", args.repository):
        raise ValueError("invalid repository")
    refs = run(["git", "ls-remote", "https://github.com/" + args.repository + ".git", "refs/tags/" + args.version])
    if not refs or refs.split()[0] != args.revision:
        raise ValueError("public tag differs from build")
    if not SHA.fullmatch(args.revision):
        raise ValueError("invalid publication revision")
    files = sorted((args.output / "publish").iterdir())
    if any(p.is_symlink() or not p.is_file() for p in files) or {p.name: sha(p) for p in files} != sealed["files"]:
        raise ValueError("sealed assets changed")
    run(["gh", "release", "create", args.version, *files, "--repo", args.repository,
         "--verify-tag", "--title", "Gonetik Community " + args.version,
         "--notes-file", args.output / "bundle/release-notes.txt", "--draft"])
    with tempfile.TemporaryDirectory() as temp:
        run(["gh", "release", "download", args.version, "--repo", args.repository, "--dir", temp])
        if {p.name: sha(p) for p in Path(temp).iterdir()} != sealed["files"]:
            raise ValueError("hosted assets differ; inspect retained draft")
    run(["gh", "release", "edit", args.version, "--repo", args.repository, "--draft=false"])
    result = json.loads(run(["gh", "release", "view", args.version, "--repo", args.repository, "--json", "isDraft,tagName"]))
    if result["isDraft"] or result["tagName"] != args.version:
        raise ValueError("publication not verified")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    b = commands.add_parser("build")
    b.add_argument("--source", type=Path, default=ROOT)
    b.add_argument("--notes", type=Path, required=True)
    b.add_argument("--go", default="go")
    b.set_defaults(edition="community")
    s = commands.add_parser("seal")
    s.add_argument("--signer", type=Path, required=True)
    s.add_argument("--key-env", required=True)
    p = commands.add_parser("publish")
    p.add_argument("--repository", required=True)
    for command in (b, s, p):
        command.add_argument("--output", type=Path, required=True)
        command.add_argument("--version", required=True)
        command.add_argument("--revision", required=True)
    for command in (b, s):
        command.add_argument("--public-key", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps({"build": build, "seal": seal, "publish": publish}[args.command](args), indent=2))


if __name__ == "__main__":
    main()
