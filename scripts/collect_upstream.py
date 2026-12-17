#!/usr/bin/env python3
"""Collect official Xray-core and Caddy release archives for the registry.

Only the official GitHub releases of ``XTLS/Xray-core`` and
``caddyserver/caddy`` are accepted. Each run resolves the repository's current
"latest" release (never a pinned version, prerelease, draft, or mirror), selects
assets by exact official filename, verifies every upstream digest the release
provides, and downloads into a private staging directory. Versioned files and a
package plan are committed only after both packages passed every check. Failure
removes everything staged or newly moved by this run so no partial set remains.

This script only fetches data. It never executes downloaded content, never
reads release signing keys or FTP credentials, and sends a GitHub token only to
api.github.com. Python's standard library is sufficient.
"""
from __future__ import annotations

import argparse
import hashlib
import http.client
import json
import os
import re
import shutil
import sys
import tempfile
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Mapping
from urllib.parse import quote, urlsplit

GITHUB_API_BASE = "https://api.github.com"
GITHUB_DOWNLOAD_BASE = "https://github.com"
USER_AGENT = "vpshub-m4-collector/1.0 (+https://github.com/meijia115/2027vpshub)"
SNAPSHOT_TAG = "registry-v1"
ARCHES = ("amd64", "arm64")

MAX_RELEASE_JSON_BYTES = 4 * 1024 * 1024
MAX_CHECKSUM_BYTES = 256 * 1024
MAX_ARCHIVE_BYTES = 256 * 1024 * 1024
DEFAULT_TIMEOUT_SECONDS = 180.0
DEFAULT_ATTEMPTS = 4
DEFAULT_BACKOFF_SECONDS = 1.0
DEFAULT_MAX_BACKOFF_SECONDS = 30.0

RELEASE_VERSION_RE = re.compile(
    r"^v?(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)"
    r"(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$"
)
HEX_RE = re.compile(r"^[0-9a-f]+$")
SAFE_UPSTREAM_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,127}$")
SAFE_REGISTRY_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,127}$")
ALLOWED_REDIRECT_HOSTS = {
    "api.github.com",
    "github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
    "github-releases.githubusercontent.com",
}

logger_type = Callable[[str], None]


class CollectionError(RuntimeError):
    """The official upstream could not be collected according to contract."""


class RetryableFetchError(RuntimeError):
    """A transient network/HTTP failure that may succeed on another attempt."""

    def __init__(
        self,
        message: str,
        *,
        status: int | None = None,
        rate_limited: bool = False,
        retry_after: float | None = None,
    ) -> None:
        super().__init__(message)
        self.status = status
        self.rate_limited = rate_limited
        self.retry_after = retry_after


class FatalFetchError(RuntimeError):
    """A non-retryable HTTP failure (wrong URL, permission, oversized body...)."""


FetchFunc = Callable[[str, Mapping[str, str], int, float], tuple[bytes, Mapping[str, str]]]
SleepFunc = Callable[[float], None]


@dataclass(frozen=True, slots=True)
class PackageSpec:
    slug: str
    display_name: str
    repo: str
    upgrade: bool
    archive_ext: str
    policy: str
    upstream_asset_name: Callable[[str, str], str]
    checksum_kind: str


def _xray_asset_name(arch: str, version: str) -> str:
    names = {
        "amd64": "Xray-linux-64.zip",
        "arm64": "Xray-linux-arm64-v8a.zip",
    }
    if arch not in names:
        raise CollectionError(f"xray has no supported asset rule for architecture {arch!r}")
    return names[arch]


def _caddy_asset_name(arch: str, version: str) -> str:
    if arch not in ARCHES:
        raise CollectionError(f"caddy has no supported asset rule for architecture {arch!r}")
    normalized = version[1:] if version.startswith("v") else version
    return f"caddy_{normalized}_linux_{arch}.tar.gz"


XRAY_SPEC = PackageSpec(
    slug="xray",
    display_name="Xray-core",
    repo="XTLS/Xray-core",
    upgrade=True,
    archive_ext=".zip",
    policy="latest",
    upstream_asset_name=_xray_asset_name,
    checksum_kind="xray-dgst",
)
CADDY_SPEC = PackageSpec(
    slug="caddy",
    display_name="Caddy Web Server",
    repo="caddyserver/caddy",
    upgrade=False,
    archive_ext=".tar.gz",
    policy="latest",
    upstream_asset_name=_caddy_asset_name,
    checksum_kind="caddy-checksums",
)
UPSTREAM_SPECS = (XRAY_SPEC, CADDY_SPEC)


def log(message: str) -> None:
    print(f"[collect] {message}", flush=True)


def _safe_url(url: str) -> str:
    parts = urlsplit(url)
    return f"{parts.scheme}://{parts.netloc}{parts.path}"


def _require_https(url: str) -> None:
    parts = urlsplit(url)
    if parts.scheme != "https" or not parts.hostname or parts.username or parts.password:
        raise FatalFetchError(f"refusing non-HTTPS or credential-bearing URL: {_safe_url(url)}")


class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Only follow HTTPS redirects that stay on GitHub-controlled hosts."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[no-untyped-def]
        parts = urlsplit(newurl)
        host = (parts.hostname or "").lower()
        if parts.scheme != "https" or not (
            host in ALLOWED_REDIRECT_HOSTS or host.endswith(".githubusercontent.com")
        ):
            raise FatalFetchError(
                f"refusing redirect from GitHub to non-official host {host or '<none>'}"
            )
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _retry_after_seconds(headers: Mapping[str, str]) -> float | None:
    retry_after = headers.get("retry-after")
    if retry_after:
        try:
            return max(0.0, float(retry_after.strip()))
        except ValueError:
            return None
    reset = headers.get("x-ratelimit-reset")
    if reset and headers.get("x-ratelimit-remaining") == "0":
        try:
            return max(0.0, float(int(reset) - time.time()))
        except (TypeError, ValueError):
            return None
    return None


def urllib_fetch(
    url: str, headers: Mapping[str, str], max_bytes: int, timeout: float
) -> tuple[bytes, Mapping[str, str]]:
    """Fetch one bounded HTTPS response, mapping failures to retryable/fatal errors."""
    _require_https(url)
    request = urllib.request.Request(url, headers=dict(headers), method="GET")
    opener = urllib.request.build_opener(_SafeRedirectHandler())
    try:
        with opener.open(request, timeout=timeout) as response:
            status = getattr(response, "status", 200)
            if status != 200:
                raise FatalFetchError(f"HTTP {status} for {_safe_url(url)}")
            declared = response.headers.get("Content-Length")
            if declared is not None:
                try:
                    declared_size = int(declared)
                except ValueError:
                    declared_size = None
                if declared_size is not None and declared_size > max_bytes:
                    raise FatalFetchError(
                        f"response for {_safe_url(url)} exceeds {max_bytes} bytes"
                    )
            body = response.read(max_bytes + 1)
            if len(body) > max_bytes:
                raise FatalFetchError(f"response for {_safe_url(url)} exceeds {max_bytes} bytes")
            lowered = {key.lower(): value for key, value in response.headers.items()}
            return body, lowered
    except urllib.error.HTTPError as exc:
        lowered = (
            {key.lower(): value for key, value in exc.headers.items()} if exc.headers else {}
        )
        message = f"HTTP {exc.code} for {_safe_url(url)}"
        rate_limited = exc.code == 429 or (
            exc.code == 403
            and (lowered.get("x-ratelimit-remaining") == "0" or "retry-after" in lowered)
        )
        if rate_limited:
            raise RetryableFetchError(
                f"{message} (rate limited)",
                status=exc.code,
                rate_limited=True,
                retry_after=_retry_after_seconds(lowered),
            ) from None
        if exc.code in {408, 425, 500, 502, 503, 504}:
            raise RetryableFetchError(
                message, status=exc.code, retry_after=_retry_after_seconds(lowered)
            ) from None
        raise FatalFetchError(message) from None
    except (urllib.error.URLError, TimeoutError, ConnectionError, OSError, http.client.HTTPException) as exc:
        reason = getattr(exc, "reason", exc)
        raise RetryableFetchError(
            f"network error for {_safe_url(url)}: {type(reason).__name__}: {reason}"
        ) from None


def _request_headers(url: str, token: str | None, *, accept: str) -> dict[str, str]:
    headers = {"User-Agent": USER_AGENT, "Accept": accept}
    parsed = urlsplit(url)
    # The token is only ever sent to the fixed GitHub API host, never to asset
    # download hosts (including signed redirect targets).
    if token and parsed.scheme == "https" and parsed.hostname == "api.github.com":
        headers["Authorization"] = f"Bearer {token}"
        headers["X-GitHub-Api-Version"] = "2022-11-28"
    return headers


def _retry_delay(
    error: RetryableFetchError, attempt: int, backoff: float, max_backoff: float
) -> float:
    if error.retry_after is not None:
        return min(max(0.0, error.retry_after), max_backoff)
    return min(backoff * (2 ** (attempt - 1)), max_backoff)


def request_with_retry(
    url: str,
    *,
    headers: Mapping[str, str],
    max_bytes: int,
    timeout: float,
    fetch: FetchFunc,
    attempts: int,
    backoff: float,
    max_backoff: float,
    sleep: SleepFunc,
    logger: logger_type,
    label: str,
) -> bytes:
    """Fetch one URL, retrying transient HTTP/network errors with bounded backoff."""
    last_error: RetryableFetchError | None = None
    for attempt in range(1, attempts + 1):
        try:
            body, _ = fetch(url, headers, max_bytes, timeout)
            return body
        except RetryableFetchError as exc:
            last_error = exc
            if attempt >= attempts:
                break
            delay = _retry_delay(exc, attempt, backoff, max_backoff)
            logger(
                f"retry {label} in {delay:.2f}s (attempt {attempt}/{attempts}): {exc}"
            )
            if delay > 0:
                sleep(delay)
        except FatalFetchError as exc:
            raise CollectionError(f"{label}: {exc}") from None
    raise CollectionError(f"{label} failed after {attempts} attempts: {last_error}")


def _parse_version_tag(repo: str, tag: Any) -> str:
    if not isinstance(tag, str) or not RELEASE_VERSION_RE.fullmatch(tag):
        raise CollectionError(
            f"{repo}: latest release tag {tag!r} is not a stable semantic version; refusing it"
        )
    return tag


def _parse_release(repo: str, raw: bytes) -> dict[str, Any]:
    try:
        release = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise CollectionError(f"{repo}: release API response is not valid JSON: {exc}") from None
    if not isinstance(release, dict):
        raise CollectionError(f"{repo}: release API response root is not an object")
    tag = _parse_version_tag(repo, release.get("tag_name"))
    if release.get("prerelease") is not False or release.get("draft") is not False:
        raise CollectionError(
            f"{repo} {tag}: latest GitHub release is marked prerelease or draft; refusing it"
        )
    html_url = release.get("html_url")
    if html_url is not None and (
        not isinstance(html_url, str)
        or not html_url.startswith(f"https://github.com/{repo}/releases/tag/")
    ):
        raise CollectionError(f"{repo} {tag}: release does not belong to the official repository")
    if not isinstance(release.get("assets"), list):
        raise CollectionError(f"{repo} {tag}: release assets list is missing")
    return release


def resolve_latest_release(
    spec: PackageSpec,
    *,
    fetch: FetchFunc,
    token: str | None,
    timeout: float,
    attempts: int,
    backoff: float,
    max_backoff: float,
    sleep: SleepFunc,
    logger: logger_type,
) -> dict[str, Any]:
    url = f"{GITHUB_API_BASE}/repos/{spec.repo}/releases/latest"
    headers = _request_headers(url, token, accept="application/vnd.github+json")
    raw = request_with_retry(
        url,
        headers=headers,
        max_bytes=MAX_RELEASE_JSON_BYTES,
        timeout=timeout,
        fetch=fetch,
        attempts=attempts,
        backoff=backoff,
        max_backoff=max_backoff,
        sleep=sleep,
        logger=logger,
        label=f"{spec.slug} latest release metadata",
    )
    return _parse_release(spec.repo, raw)


def _find_release_asset(
    spec: PackageSpec, release: Mapping[str, Any], tag: str, name: str
) -> dict[str, Any]:
    if not SAFE_UPSTREAM_NAME_RE.fullmatch(name):
        raise CollectionError(f"{spec.slug} {tag}: unsafe expected upstream asset name {name!r}")
    assets = release.get("assets") or []
    matches = [
        asset for asset in assets if isinstance(asset, dict) and asset.get("name") == name
    ]
    if not matches:
        available = sorted(
            asset["name"]
            for asset in assets
            if isinstance(asset, dict) and isinstance(asset.get("name"), str)
        )
        shown = ", ".join(available[:40])
        raise CollectionError(
            f"{spec.slug} {tag}: required official asset {name!r} is missing "
            f"(release assets: {shown or '<none>'})"
        )
    if len(matches) > 1:
        raise CollectionError(
            f"{spec.slug} {tag}: official asset {name!r} appears more than once; refusing ambiguity"
        )
    asset = matches[0]
    expected_url = (
        f"{GITHUB_DOWNLOAD_BASE}/{spec.repo}/releases/download/"
        f"{quote(tag, safe='')}/{quote(name, safe='')}"
    )
    if asset.get("browser_download_url") != expected_url:
        raise CollectionError(
            f"{spec.slug} {tag}: asset {name!r} does not use the official GitHub release URL"
        )
    size = asset.get("size")
    if type(size) is not int or size <= 0:
        raise CollectionError(f"{spec.slug} {tag}: asset {name!r} has an invalid declared size")
    return asset


def _parse_api_digest(spec: PackageSpec, tag: str, name: str, digest: Any) -> tuple[str, str] | None:
    if digest in (None, ""):
        return None
    if not isinstance(digest, str) or ":" not in digest:
        raise CollectionError(f"{spec.slug} {tag}: invalid GitHub API digest for {name!r}")
    algorithm, value = digest.split(":", 1)
    algorithm = algorithm.lower()
    value = value.lower()
    if algorithm not in ("sha256", "sha512"):
        raise CollectionError(
            f"{spec.slug} {tag}: unsupported GitHub API digest algorithm {algorithm!r} for {name!r}"
        )
    expected_length = 64 if algorithm == "sha256" else 128
    if len(value) != expected_length or not HEX_RE.fullmatch(value):
        raise CollectionError(f"{spec.slug} {tag}: malformed GitHub API digest for {name!r}")
    return algorithm, value


def _download_release_asset(
    spec: PackageSpec,
    release: Mapping[str, Any],
    tag: str,
    name: str,
    *,
    max_bytes: int,
    fetch: FetchFunc,
    token: str | None,
    timeout: float,
    attempts: int,
    backoff: float,
    max_backoff: float,
    sleep: SleepFunc,
    logger: logger_type,
    label: str,
) -> tuple[bytes, list[str]]:
    asset = _find_release_asset(spec, release, tag, name)
    if asset["size"] > max_bytes:
        raise CollectionError(
            f"{spec.slug} {tag}: asset {name!r} declares {asset['size']} bytes, "
            f"exceeding the {max_bytes}-byte safety limit"
        )
    api_digest = _parse_api_digest(spec, tag, name, asset.get("digest"))
    url = (
        f"{GITHUB_DOWNLOAD_BASE}/{spec.repo}/releases/download/"
        f"{quote(tag, safe='')}/{quote(name, safe='')}"
    )
    headers = _request_headers(url, token, accept="application/octet-stream")
    body = request_with_retry(
        url,
        headers=headers,
        max_bytes=max_bytes,
        timeout=timeout,
        fetch=fetch,
        attempts=attempts,
        backoff=backoff,
        max_backoff=max_backoff,
        sleep=sleep,
        logger=logger,
        label=label,
    )
    if len(body) != asset["size"]:
        raise CollectionError(
            f"{spec.slug} {tag}: downloaded {name!r} is {len(body)} bytes but the release "
            f"declares {asset['size']} bytes"
        )
    verified: list[str] = []
    if api_digest is not None:
        algorithm, expected = api_digest
        actual = hashlib.new(algorithm, body).hexdigest()
        if actual != expected:
            raise CollectionError(
                f"{spec.slug} {tag}: GitHub API {algorithm} digest mismatch for {name!r} "
                f"(expected {expected}, got {actual})"
            )
        verified.append(f"github-api-{algorithm}")
    return body, verified


def _parse_xray_dgst(text: str, label: str) -> dict[str, str]:
    entries: dict[str, str] = {}
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        if "=" not in stripped:
            raise CollectionError(f"{label}: malformed upstream digest line")
        key, value = (part.strip() for part in stripped.split("=", 1))
        key = key.upper()
        value = value.lower()
        if key in entries:
            raise CollectionError(f"{label}: duplicate upstream digest entry {key}")
        entries[key] = value
    for key, length in (("SHA2-256", 64), ("SHA2-512", 128)):
        if key in entries and (len(entries[key]) != length or not HEX_RE.fullmatch(entries[key])):
            raise CollectionError(f"{label}: malformed {key} upstream digest")
    if "SHA2-256" not in entries:
        raise CollectionError(f"{label}: upstream digest file has no SHA2-256 entry")
    parsed = {"sha256": entries["SHA2-256"]}
    if "SHA2-512" in entries:
        parsed["sha512"] = entries["SHA2-512"]
    return parsed


def _parse_caddy_checksums(text: str, label: str) -> dict[str, str]:
    entries: dict[str, str] = {}
    for line in text.splitlines():
        if not line:
            continue
        match = re.fullmatch(r"([0-9a-f]{128})  (\S+)", line)
        if not match:
            raise CollectionError(
                f"{label}: unexpected upstream SHA-512 checksum line format; review upstream change"
            )
        digest, filename = match.groups()
        if filename in entries:
            raise CollectionError(f"{label}: duplicate upstream checksum entry for {filename}")
        entries[filename] = digest
    if not entries:
        raise CollectionError(f"{label}: upstream checksum file is empty")
    return entries


def _expected_digests_for_release(
    spec: PackageSpec,
    release: Mapping[str, Any],
    tag: str,
    *,
    fetch: FetchFunc,
    token: str | None,
    timeout: float,
    attempts: int,
    backoff: float,
    max_backoff: float,
    sleep: SleepFunc,
    logger: logger_type,
) -> tuple[dict[str, dict[str, str]], list[str]]:
    """Download and parse upstream-published digest evidence for every arch archive."""
    expected: dict[str, dict[str, str]] = {}
    sources: list[str] = []
    if spec.checksum_kind == "xray-dgst":
        for arch in ARCHES:
            name = spec.upstream_asset_name(arch, tag) + ".dgst"
            raw, _ = _download_release_asset(
                spec,
                release,
                tag,
                name,
                max_bytes=MAX_CHECKSUM_BYTES,
                fetch=fetch,
                token=token,
                timeout=timeout,
                attempts=attempts,
                backoff=backoff,
                max_backoff=max_backoff,
                sleep=sleep,
                logger=logger,
                label=f"{spec.slug} {arch} digest file",
            )
            try:
                text = raw.decode("ascii")
            except UnicodeDecodeError as exc:
                raise CollectionError(f"{spec.slug} {tag}: digest file {name!r} is not ASCII") from exc
            expected[arch] = _parse_xray_dgst(text, f"{spec.slug} {tag} {name}")
            sources.append(name)
        return expected, sources
    if spec.checksum_kind == "caddy-checksums":
        normalized = tag[1:] if tag.startswith("v") else tag
        name = f"caddy_{normalized}_checksums.txt"
        raw, _ = _download_release_asset(
            spec,
            release,
            tag,
            name,
            max_bytes=MAX_CHECKSUM_BYTES,
            fetch=fetch,
            token=token,
            timeout=timeout,
            attempts=attempts,
            backoff=backoff,
            max_backoff=max_backoff,
            sleep=sleep,
            logger=logger,
            label=f"{spec.slug} checksums file",
        )
        try:
            text = raw.decode("ascii")
        except UnicodeDecodeError as exc:
            raise CollectionError(f"{spec.slug} {tag}: checksum file {name!r} is not ASCII") from exc
        entries = _parse_caddy_checksums(text, f"{spec.slug} {tag} {name}")
        for arch in ARCHES:
            archive_name = spec.upstream_asset_name(arch, tag)
            if archive_name not in entries:
                raise CollectionError(
                    f"{spec.slug} {tag}: upstream checksum file has no entry for {archive_name!r}"
                )
            expected[arch] = {"sha512": entries[archive_name]}
        return expected, [name]
    raise CollectionError(f"{spec.slug}: unknown checksum strategy {spec.checksum_kind!r}")


def _write_staged_file(path: Path, data: bytes) -> None:
    if path.exists() or path.is_symlink():
        raise CollectionError(f"staging file already exists: {path.name}")
    with path.open("xb") as handle:
        handle.write(data)
        handle.flush()
        os.fsync(handle.fileno())


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def _collect_package(
    spec: PackageSpec,
    staging_dir: Path,
    *,
    fetch: FetchFunc,
    token: str | None,
    timeout: float,
    attempts: int,
    backoff: float,
    max_backoff: float,
    sleep: SleepFunc,
    logger: logger_type,
) -> tuple[dict[str, Any], dict[str, Any]]:
    release = resolve_latest_release(
        spec,
        fetch=fetch,
        token=token,
        timeout=timeout,
        attempts=attempts,
        backoff=backoff,
        max_backoff=max_backoff,
        sleep=sleep,
        logger=logger,
    )
    tag = release["tag_name"]
    logger(f"{spec.slug}: official latest release {spec.repo} -> {tag}")
    expected_digests, checksum_sources = _expected_digests_for_release(
        spec,
        release,
        tag,
        fetch=fetch,
        token=token,
        timeout=timeout,
        attempts=attempts,
        backoff=backoff,
        max_backoff=max_backoff,
        sleep=sleep,
        logger=logger,
    )

    plan_assets: dict[str, dict[str, str]] = {}
    report_assets: dict[str, dict[str, Any]] = {}
    for arch in ARCHES:
        upstream_name = spec.upstream_asset_name(arch, tag)
        registry_name = f"{spec.slug}-{tag}-linux-{arch}{spec.archive_ext}"
        if not SAFE_REGISTRY_NAME_RE.fullmatch(registry_name):
            raise CollectionError(f"{spec.slug} {tag}: unsafe versioned registry filename {registry_name!r}")
        raw, verified = _download_release_asset(
            spec,
            release,
            tag,
            upstream_name,
            max_bytes=MAX_ARCHIVE_BYTES,
            fetch=fetch,
            token=token,
            timeout=timeout,
            attempts=attempts,
            backoff=backoff,
            max_backoff=max_backoff,
            sleep=sleep,
            logger=logger,
            label=f"{spec.slug} {arch} official archive",
        )
        if not raw:
            raise CollectionError(f"{spec.slug} {tag}: downloaded {upstream_name!r} is empty")
        sha256 = hashlib.sha256(raw).hexdigest()
        sha512 = hashlib.sha512(raw).hexdigest()
        expected = expected_digests[arch]
        if "sha256" in expected:
            if sha256 != expected["sha256"]:
                raise CollectionError(
                    f"{spec.slug} {tag} {arch}: upstream SHA-256 mismatch for {upstream_name!r} "
                    f"(expected {expected['sha256']}, got {sha256})"
                )
            verified.append("dgst-sha2-256")
        if "sha512" in expected:
            if sha512 != expected["sha512"]:
                raise CollectionError(
                    f"{spec.slug} {tag} {arch}: upstream SHA-512 mismatch for {upstream_name!r} "
                    f"(expected {expected['sha512']}, got {sha512})"
                )
            verified.append("dgst-sha2-512" if spec.checksum_kind == "xray-dgst" else "checksums-sha512")
        if not verified:
            # Current specs always publish digest evidence. Keeping this guard
            # makes a future spec without any upstream digest an explicit review
            # decision instead of a silent downgrade.
            raise CollectionError(
                f"{spec.slug} {tag} {arch}: no upstream digest evidence was verified for {upstream_name!r}"
            )
        _write_staged_file(staging_dir / registry_name, raw)
        plan_assets[arch] = {"filename": registry_name}
        report_assets[arch] = {
            "upstream_name": upstream_name,
            "upstream_url": (
                f"{GITHUB_DOWNLOAD_BASE}/{spec.repo}/releases/download/"
                f"{quote(tag, safe='')}/{quote(upstream_name, safe='')}"
            ),
            "filename": registry_name,
            "sha256": sha256,
            "size": len(raw),
            "verified_digests": verified,
        }
        logger(
            f"{spec.slug} {tag} {arch}: {upstream_name} -> {registry_name} "
            f"({len(raw)} bytes, sha256={sha256}, verified={', '.join(verified)})"
        )

    package = {
        "slug": spec.slug,
        "display_name": spec.display_name,
        "repo": spec.repo,
        "version": tag,
        "policy": spec.policy,
        "upgrade": spec.upgrade,
        "assets": plan_assets,
    }
    report_package = {
        "slug": spec.slug,
        "display_name": spec.display_name,
        "repo": spec.repo,
        "version": tag,
        "policy": spec.policy,
        "upgrade": spec.upgrade,
        "checksum_sources": checksum_sources,
        "assets": report_assets,
    }
    return package, report_package


def _write_text_atomic(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent)
    )
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary_name, path)
    except BaseException:
        try:
            os.unlink(temporary_name)
        except OSError:
            pass
        raise


def collect_release_assets(
    out_dir: Path | str,
    plan_path: Path | str,
    *,
    report_path: Path | str | None = None,
    specs: tuple[PackageSpec, ...] = UPSTREAM_SPECS,
    fetch: FetchFunc = urllib_fetch,
    token: str | None = None,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
    attempts: int = DEFAULT_ATTEMPTS,
    backoff: float = DEFAULT_BACKOFF_SECONDS,
    max_backoff: float = DEFAULT_MAX_BACKOFF_SECONDS,
    sleep: SleepFunc = time.sleep,
    logger: logger_type = log,
    snapshot_tag: str = SNAPSHOT_TAG,
) -> dict[str, Any]:
    """Collect all requested upstream packages, committing outputs only on full success."""
    if type(attempts) is not int or not 1 <= attempts <= 10:
        raise CollectionError("attempts must be an integer from 1 to 10")
    if timeout <= 0 or backoff < 0 or max_backoff < 0:
        raise CollectionError("timeout must be positive and backoff values must not be negative")
    out_dir = Path(out_dir).resolve()
    plan_path = Path(plan_path).resolve()
    report_path_resolved = Path(report_path).resolve() if report_path is not None else None
    out_dir.parent.mkdir(parents=True, exist_ok=True)
    staging_dir = Path(
        tempfile.mkdtemp(prefix=".upstream-collect-", dir=str(out_dir.parent))
    )
    created_out_dir = not out_dir.exists()
    moved: list[Path] = []
    plan_written = False
    report_written = False
    try:
        packages: list[dict[str, Any]] = []
        report_packages: list[dict[str, Any]] = []
        for spec in specs:
            package, report_package = _collect_package(
                spec,
                staging_dir,
                fetch=fetch,
                token=token,
                timeout=timeout,
                attempts=attempts,
                backoff=backoff,
                max_backoff=max_backoff,
                sleep=sleep,
                logger=logger,
            )
            packages.append(package)
            report_packages.append(report_package)
        plan = {"snapshot_tag": snapshot_tag, "packages": packages}
        report = {"snapshot_tag": snapshot_tag, "packages": report_packages}
        plan_text = json.dumps(plan, ensure_ascii=False, indent=2) + "\n"
        report_text = json.dumps(report, ensure_ascii=False, indent=2) + "\n"

        out_dir.mkdir(parents=True, exist_ok=True)
        moves: list[tuple[Path, Path]] = []
        for package in plan["packages"]:
            for arch in ARCHES:
                filename = package["assets"][arch]["filename"]
                source = staging_dir / filename
                destination = out_dir / filename
                if destination.exists() or destination.is_symlink():
                    if (
                        destination.is_symlink()
                        or not destination.is_file()
                        or _sha256_file(destination) != _sha256_file(source)
                    ):
                        raise CollectionError(
                            f"refusing to overwrite existing different release file: {filename}"
                        )
                    logger(f"existing identical release file kept: {filename}")
                else:
                    moves.append((source, destination))
        for source, destination in moves:
            os.replace(source, destination)
            moved.append(destination)
        _write_text_atomic(plan_path, plan_text)
        plan_written = True
        if report_path_resolved is not None:
            _write_text_atomic(report_path_resolved, report_text)
            report_written = True
        logger(
            f"collect complete: {len(packages)} packages, {len(packages) * len(ARCHES)} assets "
            f"-> {plan_path}"
        )
        return plan
    except BaseException:
        for destination in reversed(moved):
            try:
                destination.unlink(missing_ok=True)
            except OSError:
                pass
        if plan_written:
            try:
                plan_path.unlink(missing_ok=True)
            except OSError:
                pass
        if report_written and report_path_resolved is not None:
            try:
                report_path_resolved.unlink(missing_ok=True)
            except OSError:
                pass
        raise
    finally:
        shutil.rmtree(staging_dir, ignore_errors=True)
        if created_out_dir:
            try:
                if out_dir.exists() and not any(out_dir.iterdir()):
                    out_dir.rmdir()
            except OSError:
                pass


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", default="dist", type=Path, help="directory receiving versioned archives")
    parser.add_argument(
        "--plan", default=".work/upstream-plan.json", type=Path, help="package plan output path"
    )
    parser.add_argument(
        "--report", default=None, type=Path, help="optional machine-readable evidence report path"
    )
    parser.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT_SECONDS)
    parser.add_argument("--attempts", type=int, default=DEFAULT_ATTEMPTS)
    parser.add_argument("--backoff", type=float, default=DEFAULT_BACKOFF_SECONDS)
    parser.add_argument("--max-backoff", type=float, default=DEFAULT_MAX_BACKOFF_SECONDS)
    args = parser.parse_args(argv)
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN") or None
    try:
        collect_release_assets(
            args.out,
            args.plan,
            report_path=args.report,
            token=token,
            timeout=args.timeout,
            attempts=args.attempts,
            backoff=args.backoff,
            max_backoff=args.max_backoff,
        )
    except (CollectionError, OSError) as exc:
        print(f"[collect] ERROR: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
