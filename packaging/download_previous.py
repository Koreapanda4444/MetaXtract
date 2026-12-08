"""Fetch an exact published upgrade baseline, including matching sources/checksums."""
from __future__ import annotations

import argparse
import hashlib
import json
import platform
import re
import subprocess
from pathlib import Path


def digest(path: Path) -> str:
    value = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            value.update(block)
    return value.hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--repository", default="Koreapanda4444/MetaXtract")
    args = parser.parse_args()
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", args.version):
        raise ValueError("baseline requires an exact release version")
    targets = {"Linux": "x86_64-unknown-linux-gnu", "Windows": "x86_64-pc-windows-msvc", "Darwin": "aarch64-apple-darwin"}
    target = targets[platform.system()]
    tag = "v" + args.version
    release = json.loads(subprocess.check_output(["gh", "api", f"repos/{args.repository}/releases/tags/{tag}"], text=True, encoding="utf-8"))
    if release["draft"] or release["prerelease"] or release["tag_name"] != tag:
        raise ValueError("upgrade baseline is not the exact published stable release")
    assets = {asset["name"]: asset for asset in release["assets"]}
    suffix = ".zip" if platform.system() == "Windows" else ".tar.gz"
    names = [f"MetaXtract-{args.version}-{target}{suffix}", f"MetaXtract-sources-{args.version}-{target}.tar.gz"]
    native_names = {
        "Linux": [f"MetaXtract-{args.version}-amd64.deb", f"MetaXtract-{args.version}-x86_64.AppImage"],
        "Windows": [f"MetaXtract-{args.version}-Windows-Setup.exe"],
        "Darwin": [f"MetaXtract-{args.version}-macOS.dmg"],
    }
    names += native_names[platform.system()]
    binaries = list(names)
    names += [name + ".sha256" for name in names]
    args.output.mkdir(parents=True, exist_ok=True)
    for name in names:
        asset = assets[name]
        destination = args.output / name
        if not destination.exists():
            subprocess.run(["gh", "release", "download", tag, "--repo", args.repository, "--pattern", name, "--dir", str(args.output)], check=True)
        if destination.stat().st_size != asset["size"] or asset.get("digest") != "sha256:" + digest(destination):
            raise ValueError("published baseline asset size/digest differs: " + name)
    for name in binaries:
        expected = (args.output / (name + ".sha256")).read_text(encoding="ascii").split()
        if expected != [digest(args.output / name), name]:
            raise ValueError("published baseline sidecar checksum differs: " + name)
    record = {"version": args.version, "tag": tag, "release_id": release["id"], "url": release["html_url"], "target": target, "assets": [{"name": name, "size": assets[name]["size"], "sha256": digest(args.output / name)} for name in names]}
    (args.output / "baseline.json").write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(record))


if __name__ == "__main__":
    main()
