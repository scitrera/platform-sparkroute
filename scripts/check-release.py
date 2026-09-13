#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Scitrera LLC
# SPDX-FileCopyrightText: 2026 Fox Engine Ltd.
# SPDX-License-Identifier: AGPL-3.0-only
"""Check public dependency pins, vendored source integrity and release inputs."""
import argparse
import hashlib
import json
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]


def vendor_hashes():
    result = {}
    for path in sorted((ROOT / "vendor").rglob("*")):
        if path.is_symlink():
            raise ValueError("vendored source must not contain symlinks")
        if path.is_file():
            result[path.relative_to(ROOT).as_posix()] = hashlib.sha256(path.read_bytes()).hexdigest()
    if not result:
        raise ValueError("vendored public source is missing")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--refresh-vendor", action="store_true", help="record a reviewed go mod vendor output")
    args = parser.parse_args()
    required = ("README.md", "LICENSE", "COPYRIGHT", "NOTICE", "CONTRIBUTING.md", "CLA.md",
                "SECURITY.md", "THIRD_PARTY_NOTICES.md", "THIRD_PARTY_LICENSES.txt",
                "third-party-manifest.json", "upstream-source.json", "Dockerfile", "go.mod", "go.sum")
    for name in required:
        if not (ROOT / name).is_file():
            raise ValueError("missing release input: " + name)
    pin = json.loads((ROOT / "upstream-source.json").read_text())
    module = (ROOT / "go.mod").read_text()
    if "module github.com/scitrera/platform-sparkroute\n" not in module or re.search(r"^replace\s", module, re.M):
        raise ValueError("release module must use the public identity without local replacements")
    if pin["module"] + " " + pin["version"] not in module:
        raise ValueError("upstream module pin disagrees with provenance")
    if not re.fullmatch(r"[0-9a-f]{40}", pin["revision"]):
        raise ValueError("upstream revision must be a complete Git commit")
    if "-" in pin["version"] and not pin["version"].endswith(pin["revision"][:12]):
        raise ValueError("pseudo-version revision disagrees with provenance")
    vendor_modules = (ROOT / "vendor/modules.txt").read_text()
    if "# " + pin["module"] + " " + pin["version"] + "\n" not in vendor_modules or "=>" in vendor_modules:
        raise ValueError("vendored modules contain a replacement or stale upstream version")
    dockerfile = (ROOT / "Dockerfile").read_text()
    for key in ("VERSION", "COMMIT"):
        expected = pin["version" if key == "VERSION" else "revision"]
        if "ARG UPSTREAM_" + key + "=" + expected + "\n" not in dockerfile:
            raise ValueError("Dockerfile upstream identity is stale")
    for directory in ("cmd", "internal", "pkg", "scripts", "docs"):
        for path in (ROOT / directory).rglob("*"):
            if path.is_symlink():
                raise ValueError("source symlink requires review: " + str(path))
            if path.is_file() and path.suffix in (".go", ".py", ".md"):
                content = path.read_text()
                # Construct the denied name so the scanner does not match itself.
                if "sparkroute-" + "internal" in content or "/home/" + "drew/" in content:
                    raise ValueError("private source dependency/path in " + str(path))
    actual = vendor_hashes()
    manifest_path = ROOT / "vendor-hashes.json"
    if args.refresh_vendor:
        manifest_path.write_text(json.dumps(actual, indent=2, sort_keys=True) + "\n")
    elif json.loads(manifest_path.read_text()) != actual:
        raise ValueError("vendored dependency content changed; regenerate and review it")
    manifest = json.loads((ROOT / "third-party-manifest.json").read_text())
    for component in manifest["components"]:
        if component["name"] == "Go":
            continue
        for notice in component["notices"]:
            path = ROOT / "vendor" / component["name"] / notice["path"]
            if hashlib.sha256(path.read_bytes()).hexdigest() != notice["sha256"]:
                raise ValueError("third-party notice hash mismatch: " + str(path))
    print("Public module pins, source boundaries, vendor hashes and dependency notices verified.")


if __name__ == "__main__":
    main()
