"""Offline fixtures for M4 upstream-collector tests (no network, no real keys)."""
from __future__ import annotations

import copy
import hashlib
import json
from typing import Any
from urllib.parse import quote

from scripts.collect_upstream import (
    ARCHES,
    CADDY_SPEC,
    XRAY_SPEC,
    FatalFetchError,
)

XRAY_TAG = "v1.26.11"
CADDY_TAG = "v2.11.9"
XRAY_BYTES = {
    "amd64": b"PK\x03\x04fake-xray-amd64-archive-bytes-from-fixture",
    "arm64": b"PK\x03\x04fake-xray-arm64-archive-bytes-from-fixture-longer",
}
CADDY_BYTES = {
    "amd64": b"\x1f\x8bfake-caddy-amd64-tar-gz-fixture-bytes",
    "arm64": b"\x1f\x8bfake-caddy-arm64-tar-gz-fixture-bytes-longer",
}


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha512_hex(data: bytes) -> str:
    return hashlib.sha512(data).hexdigest()


def release_download_url(repo: str, tag: str, name: str) -> str:
    return (
        f"https://github.com/{repo}/releases/download/"
        f"{quote(tag, safe='')}/{quote(name, safe='')}"
    )


class FakeUpstream:
    """Queue-based fake for the collector's fetch(url, headers, max_bytes, timeout) hook."""

    def __init__(self) -> None:
        self.routes: dict[str, list[Any]] = {}
        self.requests: list[dict[str, Any]] = []
        self.sleeps: list[float] = []
        self.releases: dict[str, dict[str, Any]] = {}
        self.archives: dict[tuple[str, str], bytes] = {}
        self.digest_files: dict[str, bytes] = {}

    def queue(self, url: str, *items: Any) -> None:
        self.routes.setdefault(url, []).extend(items)

    def set_bytes(self, url: str, data: bytes) -> None:
        self.routes[url] = [data]

    def fetch(self, url: str, headers: Any, max_bytes: int, timeout: float) -> tuple[bytes, dict[str, str]]:
        self.requests.append(
            {"url": url, "headers": dict(headers), "max_bytes": max_bytes, "timeout": timeout}
        )
        queue = self.routes.get(url)
        if not queue:
            raise FatalFetchError(f"HTTP 404 for fixture URL {url}")
        item = queue.pop(0)
        if isinstance(item, BaseException):
            raise item
        if isinstance(item, bytes):
            return item, {}
        raise AssertionError(f"unsupported fake response for {url}: {type(item)!r}")

    def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)

    def api_url(self, slug: str) -> str:
        spec = XRAY_SPEC if slug == "xray" else CADDY_SPEC
        return f"https://api.github.com/repos/{spec.repo}/releases/latest"

    def set_release(self, slug: str, release: dict[str, Any]) -> None:
        self.releases[slug] = release
        self.set_bytes(self.api_url(slug), (json.dumps(release) + "\n").encode("utf-8"))

    def download_url(self, slug: str, name: str) -> str:
        spec = XRAY_SPEC if slug == "xray" else CADDY_SPEC
        tag = self.releases[slug]["tag_name"]
        return release_download_url(spec.repo, tag, name)

    def archive(self, slug: str, arch: str) -> bytes:
        return self.archives[(slug, arch)]

    def requests_to(self, fragment: str) -> list[dict[str, Any]]:
        return [request for request in self.requests if fragment in request["url"]]


def _asset(repo: str, tag: str, name: str, data: bytes, *, api_digest: bool) -> dict[str, Any]:
    asset: dict[str, Any] = {
        "name": name,
        "size": len(data),
        "browser_download_url": release_download_url(repo, tag, name),
        "content_type": "application/octet-stream",
    }
    if api_digest:
        asset["digest"] = "sha256:" + hashlib.sha256(data).hexdigest()
    return asset


def _release(repo: str, tag: str, assets: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "tag_name": tag,
        "name": tag,
        "draft": False,
        "prerelease": False,
        "html_url": f"https://github.com/{repo}/releases/tag/{tag}",
        "assets": assets,
    }


def make_fake_upstream(
    *,
    xray_tag: str = XRAY_TAG,
    caddy_tag: str = CADDY_TAG,
    api_digests: bool = True,
    xray_bytes: dict[str, bytes] | None = None,
    caddy_bytes: dict[str, bytes] | None = None,
) -> FakeUpstream:
    """Build coherent official-release metadata plus assets and digest files."""
    fake = FakeUpstream()
    xray_bytes = dict(XRAY_BYTES if xray_bytes is None else xray_bytes)
    caddy_bytes = dict(CADDY_BYTES if caddy_bytes is None else caddy_bytes)
    for arch in ARCHES:
        fake.archives[("xray", arch)] = xray_bytes[arch]
        fake.archives[("caddy", arch)] = caddy_bytes[arch]

    # Xray-core: one .dgst per archive with MD5/SHA1/SHA2-256/SHA2-512 lines.
    xray_assets: list[dict[str, Any]] = []
    for arch in ARCHES:
        name = XRAY_SPEC.upstream_asset_name(arch, xray_tag)
        data = xray_bytes[arch]
        dgst = (
            "MD5= 0123456789abcdef0123456789abcdef\n"
            "SHA1= 0123456789abcdef0123456789abcdef01234567\n"
            f"SHA2-256= {sha256_hex(data)}\n"
            f"SHA2-512= {sha512_hex(data)}\n"
        ).encode("ascii")
        digest_name = name + ".dgst"
        fake.digest_files[digest_name] = dgst
        fake.set_bytes(release_download_url(XRAY_SPEC.repo, xray_tag, digest_name), dgst)
        fake.set_bytes(release_download_url(XRAY_SPEC.repo, xray_tag, name), data)
        xray_assets.append(_asset(XRAY_SPEC.repo, xray_tag, name, data, api_digest=api_digests))
        xray_assets.append(
            _asset(XRAY_SPEC.repo, xray_tag, digest_name, dgst, api_digest=api_digests)
        )
    # Decoys that a fuzzy collector could wrongly choose; no route is registered.
    for decoy in ("Xray-linux-arm64.zip", "Xray-linux-arm64-v8a.zip.sha256", "Xray-linux-64.zip.sig"):
        xray_assets.append(_asset(XRAY_SPEC.repo, xray_tag, decoy, b"unused-decoy-bytes", api_digest=False))
    fake.set_release("xray", _release(XRAY_SPEC.repo, xray_tag, xray_assets))

    # Caddy: one checksums.txt with SHA-512 entries; archives plus .sig/.pem/SBOM decoys.
    caddy_assets: list[dict[str, Any]] = []
    checksum_lines = []
    for arch in ARCHES:
        name = CADDY_SPEC.upstream_asset_name(arch, caddy_tag)
        data = caddy_bytes[arch]
        fake.set_bytes(release_download_url(CADDY_SPEC.repo, caddy_tag, name), data)
        caddy_assets.append(_asset(CADDY_SPEC.repo, caddy_tag, name, data, api_digest=api_digests))
        checksum_lines.append(f"{sha512_hex(data)}  {name}")
    # Other-platform entries in the upstream checksum file must be tolerated.
    checksum_lines.append(f"{'ab' * 64}  caddy_{caddy_tag.lstrip('v')}_windows_amd64.zip")
    checksum_lines.append(f"{'cd' * 64}  caddy_{caddy_tag.lstrip('v')}_linux_armv7.tar.gz")
    checksum_bytes = ("\n".join(checksum_lines) + "\n").encode("ascii")
    checksum_name = f"caddy_{caddy_tag.lstrip('v')}_checksums.txt"
    fake.digest_files[checksum_name] = checksum_bytes
    fake.set_bytes(release_download_url(CADDY_SPEC.repo, caddy_tag, checksum_name), checksum_bytes)
    caddy_assets.append(
        _asset(CADDY_SPEC.repo, caddy_tag, checksum_name, checksum_bytes, api_digest=api_digests)
    )
    for decoy in (
        f"caddy_{caddy_tag.lstrip('v')}_windows_amd64.zip",
        f"caddy_{caddy_tag.lstrip('v')}_linux_armv7.tar.gz",
        f"caddy_{caddy_tag.lstrip('v')}_checksums.txt.sig",
        f"caddy_{caddy_tag.lstrip('v')}_linux_amd64.tar.gz.sig",
    ):
        caddy_assets.append(_asset(CADDY_SPEC.repo, caddy_tag, decoy, b"unused-decoy-bytes", api_digest=False))
    fake.set_release("caddy", _release(CADDY_SPEC.repo, caddy_tag, caddy_assets))
    return fake


def clone_release(fake: FakeUpstream, slug: str) -> dict[str, Any]:
    return copy.deepcopy(fake.releases[slug])
