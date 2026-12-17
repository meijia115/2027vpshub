#!/usr/bin/env python3
"""Create the M1 release-plan fragment for the VPS Hub panel itself.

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


def build_panel_plan(dist: Path, version: str, snapshot_tag: str) -> dict:
    if not SEMVER_RE.fullmatch(version):
        raise ValueError(f"panel version is not valid semantic version: {version!r}")
    if not SNAPSHOT_TAG_RE.fullmatch(snapshot_tag):
        raise ValueError(f"unsafe snapshot tag: {snapshot_tag!r}")
    assets = {}
    for arch in ("amd64", "arm64"):
        filename = f"vpshub-{version}-linux-{arch}"
        asset_path = dist / filename
        if not asset_path.is_file() or asset_path.is_symlink() or asset_path.stat().st_size == 0:
            raise ValueError(f"built panel asset is missing, empty, or a symlink: {asset_path}")
        assets[arch] = {"filename": filename}
    return {
        "snapshot_tag": snapshot_tag,
        "packages": [
            {
                "slug": "vpshub",
                "display_name": "VPS Hub",
                "repo": "meijia115/2027vpshub",
                "version": version,
                "policy": "semver",
                "upgrade": True,
                "assets": assets,
            }
        ],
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
        plan = build_panel_plan(args.dist.resolve(), args.version, args.snapshot_tag)
        write_plan(plan, args.out.resolve())
    except (OSError, ValueError) as exc:
        print(f"[plan-panel] ERROR: {exc}", file=sys.stderr)
        return 1
    assets = plan["packages"][0]["assets"]
    print(f"[plan-panel] vpshub {args.version}: {', '.join(assets)} -> {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
