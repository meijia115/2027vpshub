#!/usr/bin/env python3
"""Turn a release plan and built files into a strict, unsigned deps-manifest.json.

Manifest hashing uses bytes on disk, never a collector's unverified claim.
Signing is deliberately a separate step (sign_manifest.mjs).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SAFE_FILENAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,127}$")
SAFE_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")
SAFE_REPO_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*(?:/[A-Za-z0-9][A-Za-z0-9._-]*)?$")
SNAPSHOT_TAG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
TIMESTAMP_RE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$")
SEMVER_RE = re.compile(
    r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)"
    r"(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?"
    r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$"
)
ALLOWED_POLICIES = {"pinned", "latest", "semver"}
ALLOWED_ARCHES = {"amd64", "arm64", "noarch"}
RESERVED_FILENAMES = {"deps-manifest.json", "deps-manifest.sig", "SHA256SUMS"}
PLAN_TOP_KEYS = {"snapshot_tag", "packages"}
PLAN_PACKAGE_KEYS = {
    "slug",
    "display_name",
    "repo",
    "version",
    "policy",
    "upgrade",
    "assets",
}
PLAN_ASSET_KEYS = {"filename", "sha256", "size"}


class ManifestError(ValueError):
    """A release plan or input asset violated the registry contract."""


def sha256_file(path: Path) -> tuple[str, int]:
    digest = hashlib.sha256()
    size = 0
    with path.open("rb") as handle:
        while chunk := handle.read(1024 * 1024):
            digest.update(chunk)
            size += len(chunk)
    return digest.hexdigest(), size


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _require_nonempty_str(value: Any, field: str, max_len: int = 128) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > max_len:
        raise ManifestError(f"{field} must be a non-empty string of at most {max_len} characters")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value):
        raise ManifestError(f"{field} contains a control character")
    return value


def _validate_timestamp(value: str, field: str) -> str:
    if not isinstance(value, str) or not TIMESTAMP_RE.fullmatch(value):
        raise ManifestError(f"{field} must use UTC YYYY-MM-DDTHH:MM:SSZ format")
    try:
        datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError as exc:
        raise ManifestError(f"{field} is not a valid UTC timestamp") from exc
    return value


def build_manifest(dist_dir: Path, plan: Any, sequence: int, issued_at: str | None = None) -> dict:
    dist_dir = Path(dist_dir).resolve()
    if not dist_dir.is_dir():
        raise ManifestError(f"dist directory does not exist: {dist_dir}")
    if isinstance(sequence, bool) or not isinstance(sequence, int) or sequence < 1:
        raise ManifestError("sequence must be a positive integer")
    timestamp = _validate_timestamp(issued_at or utc_now(), "issued_at")
    if not isinstance(plan, dict) or set(plan) != PLAN_TOP_KEYS:
        raise ManifestError("plan must contain exactly snapshot_tag and packages")
    snapshot_tag = plan["snapshot_tag"]
    if not isinstance(snapshot_tag, str) or not SNAPSHOT_TAG_RE.fullmatch(snapshot_tag):
        raise ManifestError("plan.snapshot_tag is unsafe")
    raw_packages = plan["packages"]
    if not isinstance(raw_packages, list) or not raw_packages:
        raise ManifestError("plan.packages must be a non-empty list")

    seen_slugs: set[str] = set()
    seen_files: set[str] = set()
    packages: list[dict] = []
    for index, raw_package in enumerate(raw_packages):
        prefix = f"packages[{index}]"
        if not isinstance(raw_package, dict) or set(raw_package) != PLAN_PACKAGE_KEYS:
            raise ManifestError(f"{prefix} must contain exactly the documented plan fields")
        slug = raw_package["slug"]
        if not isinstance(slug, str) or not SAFE_SLUG_RE.fullmatch(slug):
            raise ManifestError(f"{prefix}.slug is unsafe")
        if slug in seen_slugs:
            raise ManifestError(f"duplicate package slug: {slug}")
        seen_slugs.add(slug)
        display_name = _require_nonempty_str(raw_package["display_name"], f"{prefix}.display_name")
        repo = raw_package["repo"]
        if not isinstance(repo, str) or not SAFE_REPO_RE.fullmatch(repo):
            raise ManifestError(f"{prefix}.repo is unsafe")
        version = raw_package["version"]
        if not isinstance(version, str) or not version or len(version) > 64 or any(ch.isspace() for ch in version):
            raise ManifestError(f"{prefix}.version is unsafe")
        if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in version):
            raise ManifestError(f"{prefix}.version contains a control character")
        policy = raw_package["policy"]
        if policy not in ALLOWED_POLICIES:
            raise ManifestError(f"{prefix}.policy must be one of {sorted(ALLOWED_POLICIES)}")
        if policy == "semver" and not SEMVER_RE.fullmatch(version):
            raise ManifestError(f"{prefix}.version must be semantic version for policy semver")
        upgrade = raw_package["upgrade"]
        if type(upgrade) is not bool:
            raise ManifestError(f"{prefix}.upgrade must be a boolean")
        raw_assets = raw_package["assets"]
        if not isinstance(raw_assets, dict) or not raw_assets:
            raise ManifestError(f"{prefix}.assets must be a non-empty mapping")
        if not set(raw_assets).issubset(ALLOWED_ARCHES):
            raise ManifestError(f"{prefix}.assets has unsupported architecture keys")
        assets: dict[str, dict] = {}
        for arch, raw_asset in raw_assets.items():
            asset_prefix = f"{prefix}.assets.{arch}"
            if not isinstance(raw_asset, dict) or not set(raw_asset).issubset(PLAN_ASSET_KEYS):
                raise ManifestError(f"{asset_prefix} contains unknown fields")
            if "filename" not in raw_asset:
                raise ManifestError(f"{asset_prefix}.filename is required")
            filename = raw_asset["filename"]
            if not isinstance(filename, str) or not SAFE_FILENAME_RE.fullmatch(filename):
                raise ManifestError(f"{asset_prefix}.filename is unsafe")
            if filename in RESERVED_FILENAMES:
                raise ManifestError(f"{asset_prefix}.filename uses a reserved manifest filename")
            if filename in seen_files:
                raise ManifestError(f"duplicate asset filename: {filename}")
            seen_files.add(filename)
            asset_path = dist_dir / filename
            if asset_path.is_symlink() or not asset_path.is_file():
                raise ManifestError(f"asset missing, not a regular file, or a symlink: {filename}")
            digest, size = sha256_file(asset_path)
            if size == 0:
                raise ManifestError(f"asset is empty: {filename}")
            if "sha256" in raw_asset:
                recorded = raw_asset["sha256"]
                if not isinstance(recorded, str) or not SHA256_RE.fullmatch(recorded.lower()):
                    raise ManifestError(f"{asset_prefix}.sha256 is not a SHA-256 hex digest")
                if digest != recorded.lower():
                    raise ManifestError(f"asset changed after collection: {filename}")
            if "size" in raw_asset:
                recorded_size = raw_asset["size"]
                if isinstance(recorded_size, bool) or not isinstance(recorded_size, int) or recorded_size != size:
                    raise ManifestError(f"asset size changed after collection: {filename}")
            assets[arch] = {"filename": filename, "sha256": digest, "size": size}
        packages.append(
            {
                "slug": slug,
                "display_name": display_name,
                "repo": repo,
                "version": version,
                "policy": policy,
                "upgrade": upgrade,
                "synced_at": timestamp,
                "assets": assets,
            }
        )
    return {
        "schema_version": 1,
        "snapshot_tag": snapshot_tag,
        "sequence": sequence,
        "issued_at": timestamp,
        "synced_at": timestamp,
        "packages": packages,
    }


def write_manifest(manifest: dict, out_path: Path) -> None:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = out_path.with_name(f"{out_path.name}.tmp-{os.getpid()}")
    try:
        with tmp_path.open("w", encoding="utf-8", newline="\n") as handle:
            json.dump(manifest, handle, ensure_ascii=False, indent=2)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, out_path)
    finally:
        tmp_path.unlink(missing_ok=True)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dist", default="dist", type=Path, help="directory containing planned assets")
    parser.add_argument("--plan", default=".work/plan.json", type=Path, help="release plan JSON")
    parser.add_argument("--out", default="dist/deps-manifest.json", type=Path, help="manifest output path")
    parser.add_argument("--sequence", required=True, type=int, help="positive, increasing release sequence")
    parser.add_argument("--issued-at", help="optional UTC timestamp for deterministic local tests")
    args = parser.parse_args()
    try:
        with args.plan.open("r", encoding="utf-8") as handle:
            plan = json.load(handle)
        manifest = build_manifest(args.dist, plan, args.sequence, args.issued_at)
        write_manifest(manifest, args.out)
    except (OSError, ValueError, ManifestError) as exc:
        print(f"[manifest] ERROR: {exc}", file=sys.stderr)
        return 1
    asset_count = sum(len(pkg["assets"]) for pkg in manifest["packages"])
    total = sum(asset["size"] for pkg in manifest["packages"] for asset in pkg["assets"].values())
    print(
        f"[manifest] {len(manifest['packages'])} packages, {asset_count} assets, "
        f"{total} bytes; sequence={manifest['sequence']} -> {args.out}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
