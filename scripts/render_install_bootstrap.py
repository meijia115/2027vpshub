#!/usr/bin/env python3
"""Render the static signed install.sh bootstrap for one release.

The bootstrap embeds the canonical project public key and the exact filenames,
sizes and SHA-256 digests of the already-built panel and installer binaries.
It verifies the signed manifest before using any release content.
"""
from __future__ import annotations

import argparse
import hashlib
import re
import sys
from pathlib import Path

PRIMARY_BASE = "https://guitu.alwaysdata.net/"
FALLBACK_BASE = "https://github.com/meijia115/2027vpshub/releases/download/registry-v1/"
PLACEHOLDER_RE = re.compile(r"@@([A-Z0-9_]+)@@")
SEMVER_RE = re.compile(
    r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)"
    r"(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$"
)
UPSTREAM_TAG_RE = re.compile(
    r"^v?(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)"
    r"(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$"
)
HTTPS_BASE_RE = re.compile(r"^https://[A-Za-z0-9.-]+(?::[0-9]{1,5})?(?:/[A-Za-z0-9._/-]*)?/$")


def _digest(path: Path) -> tuple[str, int]:
    if not path.is_file() or path.is_symlink():
        raise ValueError(f"required release asset is missing, not regular, or a symlink: {path}")
    digest = hashlib.sha256()
    size = 0
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
            size += len(chunk)
    if size <= 0:
        raise ValueError(f"required release asset is empty: {path}")
    return digest.hexdigest(), size


def asset_values(dist: Path, version: str, xray_version: str, caddy_version: str) -> dict[str, str]:
    values: dict[str, str] = {
        "VERSION": version,
        "XRAY_VERSION": xray_version,
        "CADDY_VERSION": caddy_version,
    }
    for kind, tag in (("XRAY", xray_version), ("CADDY", caddy_version)):
        if not UPSTREAM_TAG_RE.fullmatch(tag):
            raise ValueError(f"{kind.lower()} version is not a safe semantic release tag: {tag!r}")
    for arch in ("amd64", "arm64"):
        for kind, prefix in (("PANEL", "vpshub"), ("INSTALLER", "vpshub-installer")):
            filename = f"{prefix}-{version}-linux-{arch}"
            digest, size = _digest(dist / filename)
            upper = f"{kind}_{arch.upper()}"
            values[f"{upper}_FILE"] = filename
            values[f"{upper}_SHA256"] = digest
            values[f"{upper}_SIZE"] = str(size)
        for kind, filename in (
            ("XRAY", f"xray-{xray_version}-linux-{arch}.zip"),
            ("CADDY", f"caddy-{caddy_version}-linux-{arch}.tar.gz"),
        ):
            digest, size = _digest(dist / filename)
            upper = f"{kind}_{arch.upper()}"
            values[f"{upper}_FILE"] = filename
            values[f"{upper}_SHA256"] = digest
            values[f"{upper}_SIZE"] = str(size)
    return values


def render_bootstrap(
    template: str,
    public_key_pem: str,
    version: str,
    assets: dict[str, str],
    primary_base: str = PRIMARY_BASE,
    fallback_base: str = FALLBACK_BASE,
) -> str:
    if not SEMVER_RE.fullmatch(version):
        raise ValueError(f"bootstrap version is not a safe semantic version: {version!r}")
    key = public_key_pem.strip()
    if not key.startswith("-----BEGIN PUBLIC KEY-----\n") or not key.endswith("\n-----END PUBLIC KEY-----"):
        raise ValueError("public key is not a PEM public key")
    for name, url in (("primary", primary_base), ("fallback", fallback_base)):
        if not HTTPS_BASE_RE.fullmatch(url):
            raise ValueError(f"{name} base URL must be a plain HTTPS directory URL ending in /")
    values = dict(assets)
    values["VERSION"] = version
    values["PUBLIC_KEY_PEM"] = key
    values["PRIMARY_BASE_URL"] = primary_base
    values["FALLBACK_BASE_URL"] = fallback_base
    needed = {
        "VERSION",
        "XRAY_VERSION",
        "CADDY_VERSION",
        "PRIMARY_BASE_URL",
        "FALLBACK_BASE_URL",
        "PUBLIC_KEY_PEM",
        "PANEL_AMD64_FILE",
        "PANEL_AMD64_SHA256",
        "PANEL_AMD64_SIZE",
        "PANEL_ARM64_FILE",
        "PANEL_ARM64_SHA256",
        "PANEL_ARM64_SIZE",
        "INSTALLER_AMD64_FILE",
        "INSTALLER_AMD64_SHA256",
        "INSTALLER_AMD64_SIZE",
        "INSTALLER_ARM64_FILE",
        "INSTALLER_ARM64_SHA256",
        "INSTALLER_ARM64_SIZE",
        "XRAY_AMD64_FILE",
        "XRAY_AMD64_SHA256",
        "XRAY_AMD64_SIZE",
        "XRAY_ARM64_FILE",
        "XRAY_ARM64_SHA256",
        "XRAY_ARM64_SIZE",
        "CADDY_AMD64_FILE",
        "CADDY_AMD64_SHA256",
        "CADDY_AMD64_SIZE",
        "CADDY_ARM64_FILE",
        "CADDY_ARM64_SHA256",
        "CADDY_ARM64_SIZE",
    }
    missing = needed - set(values)
    if missing:
        raise ValueError(f"missing bootstrap values: {sorted(missing)}")
    for name in (
        "PANEL_AMD64_SHA256", "PANEL_ARM64_SHA256",
        "INSTALLER_AMD64_SHA256", "INSTALLER_ARM64_SHA256",
        "XRAY_AMD64_SHA256", "XRAY_ARM64_SHA256",
        "CADDY_AMD64_SHA256", "CADDY_ARM64_SHA256",
    ):
        if not re.fullmatch(r"[0-9a-f]{64}", values[name]):
            raise ValueError(f"{name} is not a lowercase SHA-256")
    for name in (
        "PANEL_AMD64_SIZE", "PANEL_ARM64_SIZE",
        "INSTALLER_AMD64_SIZE", "INSTALLER_ARM64_SIZE",
        "XRAY_AMD64_SIZE", "XRAY_ARM64_SIZE",
        "CADDY_AMD64_SIZE", "CADDY_ARM64_SIZE",
    ):
        if not re.fullmatch(r"[1-9][0-9]*", values[name]):
            raise ValueError(f"{name} is not a positive integer")
    for name in ("XRAY_VERSION", "CADDY_VERSION"):
        if not UPSTREAM_TAG_RE.fullmatch(values[name]):
            raise ValueError(f"{name} is not a safe upstream release tag")
    found = set(PLACEHOLDER_RE.findall(template))
    unknown = found - set(values)
    if unknown:
        raise ValueError(f"template has unknown placeholders: {sorted(unknown)}")
    if needed - found:
        raise ValueError(f"template did not reference required placeholders: {sorted(needed - found)}")
    rendered = template
    for name in sorted(values):
        rendered = rendered.replace(f"@@{name}@@", values[name])
    if PLACEHOLDER_RE.search(rendered):
        raise ValueError("unreplaced placeholder remains in bootstrap")
    return rendered


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dist", type=Path, default=Path("dist"), help="release assets directory")
    parser.add_argument("--version", required=True, help="release semantic version")
    parser.add_argument("--xray-version", required=True, help="Xray release tag declared by the signed manifest")
    parser.add_argument("--caddy-version", required=True, help="Caddy release tag declared by the signed manifest")
    parser.add_argument("--template", type=Path, required=True, help="bootstrap shell template")
    parser.add_argument("--public-key", type=Path, required=True, help="canonical Ed25519 public key PEM")
    parser.add_argument("--out", type=Path, default=Path("dist/install.sh"), help="rendered bootstrap path")
    parser.add_argument("--primary-base", default=PRIMARY_BASE)
    parser.add_argument("--fallback-base", default=FALLBACK_BASE)
    args = parser.parse_args()
    try:
        assets = asset_values(args.dist.resolve(), args.version, args.xray_version, args.caddy_version)
        rendered = render_bootstrap(
            args.template.read_text(encoding="utf-8"),
            args.public_key.read_text(encoding="utf-8"),
            args.version,
            assets,
            args.primary_base,
            args.fallback_base,
        )
        out = args.out.resolve()
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(rendered, encoding="utf-8", newline="\n")
        out.chmod(0o755)
    except (OSError, ValueError) as exc:
        print(f"[bootstrap] ERROR: {exc}", file=sys.stderr)
        return 1
    print(f"[bootstrap] rendered signed-bootstrap candidate {args.version} -> {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
