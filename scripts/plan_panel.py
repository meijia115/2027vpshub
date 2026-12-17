#!/usr/bin/env python3
"""Create the release plan for the VPS Hub panel and signed first-install assets.

Collectors for other packages are intentionally separate. Each collector only
produces package descriptors for the shared plan; finalize_manifest.py owns the
manifest schema, hashing, and validation for every package type.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from pathlib import Path

SEMVER_RE = re.compile(
    r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)"
    r"(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?"
    r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$"
)
SNAPSHOT_TAG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")


def _require_asset(dist: Path, filename: str) -> None:
    path = dist / filename
    if not path.is_file() or path.is_symlink() or path.stat().st_size == 0:
        raise ValueError(f"built release asset is missing, empty, or a symlink: {path}")


def build_panel_plan(
    dist: Path, version: str, snapshot_tag: str, with_installer: bool = False
) -> dict:
    if not SEMVER_RE.fullmatch(version):
        raise ValueError(f"panel version is not valid semantic version: {version!r}")
    if not SNAPSHOT_TAG_RE.fullmatch(snapshot_tag):
        raise ValueError(f"unsafe snapshot tag: {snapshot_tag!r}")
    assets = {}
    for arch in ("amd64", "arm64"):
        filename = f"vpshub-{version}-linux-{arch}"
        _require_asset(dist, filename)
        assets[arch] = {"filename": filename}
    packages = [
        {
            "slug": "vpshub",
            "display_name": "VPS Hub",
            "repo": "meijia115/2027vpshub",
            "version": version,
            "policy": "semver",
            "upgrade": True,
            "assets": assets,
        }
    ]
    if with_installer:
        _require_asset(dist, "install.sh")
        assets["noarch"] = {"filename": "install.sh"}
        installer_assets = {}
        for arch in ("amd64", "arm64"):
            filename = f"vpshub-installer-{version}-linux-{arch}"
            _require_asset(dist, filename)
            installer_assets[arch] = {"filename": filename}
        packages.append(
            {
                "slug": "vpshub-installer",
                "display_name": "VPS Hub Installer",
                "repo": "meijia115/2027vpshub",
                "version": version,
                "policy": "pinned",
                "upgrade": False,
                "assets": installer_assets,
            }
        )
    return {
        "snapshot_tag": snapshot_tag,
        "packages": packages,
    }


def write_plan(plan: dict, out_path: Path) -> None:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = out_path.with_name(f"{out_path.name}.tmp-{os.getpid()}")
    try:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        with tmp_path.open("w", encoding="utf-8", newline="\n") as handle:
            json.dump(plan, handle, ensure_ascii=False, indent=2)
            handle.write("\n")
        os.replace(tmp_path, out_path)
    finally:
        tmp_path.unlink(missing_ok=True)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dist", default="dist", type=Path, help="directory containing built binaries")
    parser.add_argument("--version", required=True, help="semantic version of the panel build")
    parser.add_argument("--snapshot-tag", default="registry-v1", help="rolling release tag / manifest snapshot tag")
    parser.add_argument("--out", default=".work/plan.json", type=Path, help="release plan output file")
    args = parser.parse_args()
    try:
        plan = build_panel_plan(
            args.dist.resolve(), args.version, args.snapshot_tag, with_installer=True
        )
        write_plan(plan, args.out.resolve())
    except (OSError, ValueError) as exc:
        print(f"[plan-panel] ERROR: {exc}", file=sys.stderr)
        return 1
    print(
        f"[plan-panel] vpshub {args.version}: {len(plan['packages'])} packages, "
        f"{sum(len(package['assets']) for package in plan['packages'])} assets -> {args.out}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
