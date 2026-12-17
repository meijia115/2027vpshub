#!/usr/bin/env python3
"""Write SHA256SUMS for exactly the registry assets, manifest, and signature."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
from pathlib import Path

SAFE_FILENAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,127}$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
CONTROL_FILES = ("deps-manifest.json", "deps-manifest.sig")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _collect_assets(manifest: dict) -> list[str]:
    packages = manifest.get("packages")
    if not isinstance(packages, list) or not packages:
        raise ValueError("manifest.packages must be a non-empty list")
    names: list[str] = []
    seen: set[str] = set()
    for package in packages:
        assets = package.get("assets") if isinstance(package, dict) else None
        if not isinstance(assets, dict) or not assets:
            raise ValueError("each manifest package must have non-empty assets")
        for asset in assets.values():
            filename = asset.get("filename") if isinstance(asset, dict) else None
            if not isinstance(filename, str) or not SAFE_FILENAME_RE.fullmatch(filename):
                raise ValueError(f"manifest contains an unsafe asset filename: {filename!r}")
            if filename in CONTROL_FILES or filename == "SHA256SUMS":
                raise ValueError(f"manifest asset uses a reserved filename: {filename}")
            if filename in seen:
                raise ValueError(f"manifest contains duplicate asset filename: {filename}")
            seen.add(filename)
            names.append(filename)
    return names


def build_checksums(dist_dir: Path) -> list[str]:
    dist_dir = Path(dist_dir).resolve()
    manifest_path = dist_dir / "deps-manifest.json"
    signature_path = dist_dir / "deps-manifest.sig"
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"cannot read deps-manifest.json: {exc}") from exc
    if not isinstance(manifest, dict):
        raise ValueError("manifest root must be an object")
    names = _collect_assets(manifest) + list(CONTROL_FILES)
    if signature_path.is_symlink() or not signature_path.is_file() or signature_path.stat().st_size == 0:
        raise ValueError("deps-manifest.sig is missing or empty")
    lines: list[str] = []
    for filename in sorted(names):
        path = dist_dir / filename
        if path.is_symlink() or not path.is_file():
            raise ValueError(f"release file missing, not regular, or a symlink: {filename}")
        digest = hashlib.sha256()
        with path.open("rb") as handle:
            while chunk := handle.read(1024 * 1024):
                digest.update(chunk)
        lines.append(f"{digest.hexdigest()}  {filename}\n")
    return lines


def write_checksums(dist_dir: Path) -> Path:
    dist_dir = Path(dist_dir).resolve()
    lines = build_checksums(dist_dir)
    output_path = dist_dir / "SHA256SUMS"
    tmp_path = output_path.with_name(f"{output_path.name}.tmp-{os.getpid()}")
    try:
        with tmp_path.open("w", encoding="utf-8", newline="\n") as handle:
            handle.writelines(lines)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, output_path)
    finally:
        tmp_path.unlink(missing_ok=True)
    return output_path


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dist", default="dist", type=Path, help="directory with assets, manifest, and signature")
    args = parser.parse_args()
    try:
        output_path = write_checksums(args.dist)
        line_count = len(output_path.read_text(encoding="utf-8").splitlines())
    except (OSError, ValueError) as exc:
        print(f"[checksums] ERROR: {exc}", file=sys.stderr)
        return 1
    print(f"[checksums] wrote {line_count} SHA-256 entries -> {output_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
