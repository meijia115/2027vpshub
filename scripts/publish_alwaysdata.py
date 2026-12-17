#!/usr/bin/env python3
"""Publish a finalized release to Alwaysdata over explicit FTPS (STARTTLS).

Alwaysdata is the mandatory primary source. This script has no skip mode:
missing credentials, an upload/rename/readback problem, or a public HTTPS
readback mismatch always exits non-zero.

Order: versioned assets -> detached signature -> manifest -> SHA256SUMS.
Uploading the new signature before the new manifest avoids exposing a window
where clients can see the new manifest paired with an old signature.
"""
from __future__ import annotations

import argparse
import base64
import binascii
import ftplib
import hashlib
import io
import json
import logging
import os
import re
import ssl
import sys
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Mapping, Protocol
from urllib.parse import urlsplit
from urllib.request import Request, urlopen

DEFAULT_FTP_HOST = "ftp-guitu.alwaysdata.net"
DEFAULT_FTP_PORT = 21
DEFAULT_REMOTE_DIR = "www"
DEFAULT_PUBLIC_BASE_URL = "https://guitu.alwaysdata.net"
DEFAULT_VERIFY_ATTEMPTS = 8
DEFAULT_VERIFY_DELAY_SECONDS = 3.0
DEFAULT_TIMEOUT_SECONDS = 60.0

CONTROL_FILES = ("deps-manifest.json", "deps-manifest.sig")
UPLOAD_CONTROL_ORDER = ("deps-manifest.sig", "deps-manifest.json", "SHA256SUMS")
SAFE_FILENAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,127}$")
SAFE_HOST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
CHECKSUM_LINE_RE = re.compile(r"^([0-9a-f]{64})  ([A-Za-z0-9][A-Za-z0-9._+-]{0,127})$")

LOGGER = logging.getLogger("vpshub.publish")


class PublishError(RuntimeError):
    """A mandatory publication step did not succeed."""


@dataclass(frozen=True, slots=True)
class UploadConfig:
    host: str
    port: int
    user: str
    password: str = field(repr=False)
    remote_dir: str = DEFAULT_REMOTE_DIR
    public_base_url: str = DEFAULT_PUBLIC_BASE_URL
    public_verify_attempts: int = DEFAULT_VERIFY_ATTEMPTS
    public_verify_delay: float = DEFAULT_VERIFY_DELAY_SECONDS
    timeout: float = DEFAULT_TIMEOUT_SECONDS

    def __post_init__(self) -> None:
        if not isinstance(self.host, str) or not SAFE_HOST_RE.fullmatch(self.host):
            raise PublishError("ALWAYSDATA_FTP_HOST is not a safe hostname")
        if type(self.port) is not int or not 1 <= self.port <= 65535:
            raise PublishError("ALWAYSDATA_FTP_PORT must be an integer from 1 to 65535")
        if not isinstance(self.user, str) or not self.user or any(ch in self.user for ch in "\r\n"):
            raise PublishError("ALWAYSDATA_FTP_USER is not configured or invalid")
        if not isinstance(self.password, str) or not self.password:
            raise PublishError("ALWAYSDATA_FTP_PASSWORD is not configured")
        self._validate_remote_dir()
        self._validate_public_base_url()
        if (
            type(self.public_verify_attempts) is not int
            or self.public_verify_attempts < 1
            or self.public_verify_attempts > 100
        ):
            raise PublishError("public verification attempts must be between 1 and 100")
        if (
            type(self.public_verify_delay) not in (int, float)
            or self.public_verify_delay < 0
            or self.public_verify_delay > 300
        ):
            raise PublishError("public verification delay must be between 0 and 300 seconds")
        if type(self.timeout) not in (int, float) or self.timeout <= 0 or self.timeout > 3600:
            raise PublishError("network timeout must be a positive number of seconds")

    def _validate_remote_dir(self) -> None:
        value = self.remote_dir
        if not isinstance(value, str) or not value or value.startswith("/") or value.endswith("/"):
            raise PublishError("ALWAYSDATA_REMOTE_DIR must be a non-empty relative directory")
        if "\\" in value or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value):
            raise PublishError("ALWAYSDATA_REMOTE_DIR contains an unsafe character")
        parts = value.split("/")
        if any(part in ("", ".", "..") for part in parts):
            raise PublishError("ALWAYSDATA_REMOTE_DIR must not contain empty, '.' or '..' path parts")

    def _validate_public_base_url(self) -> None:
        try:
            parsed = urlsplit(self.public_base_url)
            port = parsed.port
        except ValueError as exc:
            raise PublishError("PUBLIC_BASE_URL is invalid") from exc
        if parsed.username is not None or parsed.password is not None:
            raise PublishError("PUBLIC_BASE_URL must not contain credentials")
        if parsed.query or parsed.fragment:
            raise PublishError("PUBLIC_BASE_URL must not contain a query or fragment")
        if parsed.scheme == "https":
            if not parsed.hostname:
                raise PublishError("PUBLIC_BASE_URL must include a hostname")
            return
        loopback = {"127.0.0.1", "localhost", "::1"}
        if parsed.scheme == "http" and parsed.hostname in loopback:
            return
        raise PublishError("PUBLIC_BASE_URL must use HTTPS (plain HTTP is allowed only for loopback tests)")

    @classmethod
    def from_env(cls, env: Mapping[str, str]) -> "UploadConfig":
        user = env.get("ALWAYSDATA_FTP_USER", "")
        password = env.get("ALWAYSDATA_FTP_PASSWORD", "")
        if not user:
            raise PublishError("ALWAYSDATA_FTP_USER secret is not configured")
        if not password:
            raise PublishError("ALWAYSDATA_FTP_PASSWORD secret is not configured")
        host = env.get("ALWAYSDATA_FTP_HOST") or DEFAULT_FTP_HOST
        port_text = env.get("ALWAYSDATA_FTP_PORT") or str(DEFAULT_FTP_PORT)
        try:
            port = int(port_text.strip())
        except (AttributeError, ValueError) as exc:
            raise PublishError("ALWAYSDATA_FTP_PORT must be an integer") from exc
        return cls(
            host=host.strip(),
            port=port,
            user=user,
            password=password,
            remote_dir=env.get("ALWAYSDATA_REMOTE_DIR") or DEFAULT_REMOTE_DIR,
            public_base_url=env.get("PUBLIC_BASE_URL") or DEFAULT_PUBLIC_BASE_URL,
        )


@dataclass(frozen=True, slots=True)
class ReleaseBundle:
    files: dict[str, bytes]
    asset_names: tuple[str, ...]

    @property
    def upload_order(self) -> tuple[str, ...]:
        # Assets always go first. SHA256SUMS is last; signature precedes manifest.
        return self.asset_names + UPLOAD_CONTROL_ORDER


class UploadTransport(Protocol):
    def open(self) -> None: ...
    def put_staged(self, filename: str, data: bytes) -> None: ...
    def get(self, filename: str) -> bytes: ...
    def close(self) -> None: ...


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _load_json_strict(raw: bytes) -> dict:
    def reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict:
        result: dict = {}
        for key, value in pairs:
            if key in result:
                raise ValueError(f"duplicate JSON key: {key}")
            result[key] = value
        return result

    try:
        parsed = json.loads(raw.decode("utf-8"), object_pairs_hook=reject_duplicate_keys)
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        raise PublishError(f"deps-manifest.json is invalid: {exc}") from exc
    if not isinstance(parsed, dict):
        raise PublishError("deps-manifest.json root must be an object")
    return parsed


def _validate_signature_file(raw: bytes) -> None:
    try:
        text = raw.decode("ascii")
    except UnicodeDecodeError as exc:
        raise PublishError("deps-manifest.sig must be ASCII base64") from exc
    line = text[:-1] if text.endswith("\n") else text
    if not line or any(ch in line for ch in "\r\n"):
        raise PublishError("deps-manifest.sig must contain exactly one base64 line")
    try:
        signature = base64.b64decode(line, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise PublishError("deps-manifest.sig is not canonical base64") from exc
    if len(signature) != 64 or base64.b64encode(signature).decode("ascii") != line:
        raise PublishError("deps-manifest.sig is not a canonical 64-byte Ed25519 signature")


def _read_regular_file(path: Path, label: str) -> bytes:
    if path.is_symlink() or not path.is_file():
        raise PublishError(f"{label} is missing or not a regular file")
    try:
        return path.read_bytes()
    except OSError as exc:
        raise PublishError(f"cannot read {label}: {exc}") from exc


def load_release(dist_dir: Path) -> ReleaseBundle:
    """Load and locally validate the exact file inventory that will be uploaded."""
    dist_dir = Path(dist_dir).resolve()
    if not dist_dir.is_dir():
        raise PublishError(f"release directory does not exist: {dist_dir}")
    manifest_bytes = _read_regular_file(dist_dir / "deps-manifest.json", "deps-manifest.json")
    signature_bytes = _read_regular_file(dist_dir / "deps-manifest.sig", "deps-manifest.sig")
    checksum_bytes = _read_regular_file(dist_dir / "SHA256SUMS", "SHA256SUMS")
    manifest = _load_json_strict(manifest_bytes)
    if manifest.get("schema_version") != 1:
        raise PublishError("deps-manifest.json schema_version must be 1")
    packages = manifest.get("packages")
    if not isinstance(packages, list) or not packages:
        raise PublishError("deps-manifest.json packages must be a non-empty list")
    _validate_signature_file(signature_bytes)

    files: dict[str, bytes] = {
        "deps-manifest.json": manifest_bytes,
        "deps-manifest.sig": signature_bytes,
    }
    asset_names: list[str] = []
    seen: set[str] = set()
    for package in packages:
        if not isinstance(package, dict):
            raise PublishError("each manifest package must be an object")
        assets = package.get("assets")
        if not isinstance(assets, dict) or not assets:
            raise PublishError("each manifest package must declare non-empty assets")
        for arch, asset in assets.items():
            if not isinstance(asset, dict):
                raise PublishError(f"manifest asset {arch!r} must be an object")
            filename = asset.get("filename")
            digest = asset.get("sha256")
            size = asset.get("size")
            if not isinstance(filename, str) or not SAFE_FILENAME_RE.fullmatch(filename):
                raise PublishError(f"manifest contains an unsafe asset filename: {filename!r}")
            if filename in seen or filename in CONTROL_FILES or filename == "SHA256SUMS":
                raise PublishError(f"manifest contains duplicate or reserved asset filename: {filename}")
            if not isinstance(digest, str) or not SHA256_RE.fullmatch(digest):
                raise PublishError(f"manifest sha256 is invalid for {filename}")
            if type(size) is not int or size <= 0:
                raise PublishError(f"manifest size is invalid for {filename}")
            data = _read_regular_file(dist_dir / filename, filename)
            if len(data) != size or _sha256(data) != digest:
                raise PublishError(f"asset does not match manifest hash/size: {filename}")
            files[filename] = data
            seen.add(filename)
            asset_names.append(filename)
    if not asset_names:
        raise PublishError("release has no assets")

    if not checksum_bytes.endswith(b"\n"):
        raise PublishError("SHA256SUMS must end with a newline")
    try:
        checksum_text = checksum_bytes.decode("ascii")
    except UnicodeDecodeError as exc:
        raise PublishError("SHA256SUMS must be ASCII") from exc
    entries: dict[str, str] = {}
    for line in checksum_text.splitlines():
        match = CHECKSUM_LINE_RE.fullmatch(line)
        if not match:
            raise PublishError("SHA256SUMS contains a malformed line")
        digest, filename = match.groups()
        if filename in entries:
            raise PublishError(f"SHA256SUMS contains duplicate entry: {filename}")
        entries[filename] = digest
    expected = set(asset_names) | set(CONTROL_FILES)
    if set(entries) != expected:
        raise PublishError("SHA256SUMS entries do not exactly match the manifest inventory")
    for filename in sorted(expected):
        if _sha256(files[filename]) != entries[filename]:
            raise PublishError(f"SHA256SUMS digest mismatch for {filename}")
    files["SHA256SUMS"] = checksum_bytes
    return ReleaseBundle(files=files, asset_names=tuple(asset_names))


class FTPSClient:
    """Thin explicit-FTPS transport: TLS-verified control and encrypted data."""

    def __init__(self, config: UploadConfig) -> None:
        self._config = config
        self._ftp: ftplib.FTP_TLS | None = None

    def open(self) -> None:
        context = ssl.create_default_context()
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        ftp = ftplib.FTP_TLS(context=context, timeout=self._config.timeout)
        try:
            ftp.connect(self._config.host, self._config.port)
            ftp.auth()  # explicit AUTH TLS before sending USER/PASS
            ftp.login(self._config.user, self._config.password)
            ftp.prot_p()  # encrypt the data connection as well
            ftp.set_pasv(True)
            ftp.cwd(self._config.remote_dir)
        except BaseException:
            ftp.close()
            raise
        self._ftp = ftp

    def _require(self) -> ftplib.FTP_TLS:
        if self._ftp is None:
            raise PublishError("FTPS transport is not open")
        return self._ftp

    def put_staged(self, filename: str, data: bytes) -> None:
        ftp = self._require()
        temp_name = f".vpshub-upload-{uuid.uuid4().hex}-{filename}.part"
        try:
            ftp.storbinary(f"STOR {temp_name}", io.BytesIO(data), blocksize=1024 * 1024)
            ftp.rename(temp_name, filename)
        except BaseException:
            try:
                ftp.delete(temp_name)
            except Exception:
                pass
            raise

    def get(self, filename: str) -> bytes:
        ftp = self._require()
        buffer = io.BytesIO()
        ftp.retrbinary(f"RETR {filename}", buffer.write, blocksize=1024 * 1024)
        return buffer.getvalue()

    def close(self) -> None:
        ftp, self._ftp = self._ftp, None
        if ftp is None:
            return
        try:
            ftp.quit()
        except Exception:
            try:
                ftp.close()
            except Exception:
                pass


def fetch_public_bytes(url: str, expected_size: int, timeout: float) -> bytes:
    request = Request(
        url,
        headers={
            "User-Agent": "VPSHub-Publisher/1.0",
            "Cache-Control": "no-cache",
            "Pragma": "no-cache",
        },
    )
    with urlopen(request, timeout=timeout) as response:  # noqa: S310 - scheme/host validated in UploadConfig
        if response.status != 200:
            raise PublishError(f"primary readback returned HTTP {response.status}")
        data = response.read(expected_size + 1)
    if len(data) > expected_size:
        raise PublishError("primary readback response is larger than the expected file")
    return data


def _public_url(base_url: str, filename: str, nonce: str) -> str:
    return f"{base_url.rstrip('/')}/{filename}?verify={nonce}"


def verify_public_file(
    config: UploadConfig,
    filename: str,
    expected: bytes,
    fetcher: Callable[[str, int, float], bytes],
    sleeper: Callable[[float], None],
    logger: logging.Logger = LOGGER,
) -> None:
    last_problem = "no attempt completed"
    for attempt in range(1, config.public_verify_attempts + 1):
        url = _public_url(config.public_base_url, filename, uuid.uuid4().hex)
        try:
            received = fetcher(url, len(expected), config.timeout)
        except Exception as exc:  # noqa: BLE001 - every failure is retried, then fatal
            last_problem = f"{type(exc).__name__}: {exc}"
        else:
            if received == expected:
                logger.info("[alwaysdata] public HTTPS readback OK: %s (%d bytes)", filename, len(expected))
                return
            last_problem = "content does not match the local bytes"
        logger.warning(
            "[alwaysdata] public readback not ready for %s (attempt %d/%d): %s",
            filename,
            attempt,
            config.public_verify_attempts,
            last_problem,
        )
        if attempt < config.public_verify_attempts and config.public_verify_delay > 0:
            sleeper(config.public_verify_delay)
    raise PublishError(f"primary HTTPS readback failed for {filename}: {last_problem}")


def publish_release(
    dist_dir: Path,
    config: UploadConfig,
    *,
    transport_factory: Callable[[UploadConfig], UploadTransport] = FTPSClient,
    fetcher: Callable[[str, int, float], bytes] = fetch_public_bytes,
    sleeper: Callable[[float], None] = time.sleep,
    logger: logging.Logger = LOGGER,
) -> ReleaseBundle:
    """Upload and verify every release file. Any exception means failure."""
    bundle = load_release(dist_dir)
    transport: UploadTransport | None = None
    primary_error: BaseException | None = None
    try:
        logger.info(
            "[alwaysdata] connecting via explicit FTPS to %s:%d, directory %s",
            config.host,
            config.port,
            config.remote_dir,
        )
        transport = transport_factory(config)
        transport.open()
        for filename in bundle.upload_order:
            data = bundle.files[filename]
            try:
                transport.put_staged(filename, data)
            except Exception as exc:  # noqa: BLE001 - wrap without credentials
                raise PublishError(f"FTPS upload failed for {filename}: {exc}") from exc
            try:
                remote = transport.get(filename)
            except Exception as exc:  # noqa: BLE001
                raise PublishError(f"FTPS readback failed for {filename}: {exc}") from exc
            if remote != data:
                raise PublishError(f"FTPS readback mismatch for {filename}")
            logger.info("[alwaysdata] uploaded + FTPS readback OK: %s (%d bytes)", filename, len(data))
    except BaseException as exc:
        primary_error = exc
        raise
    finally:
        if transport is not None:
            try:
                transport.close()
            except Exception as exc:  # noqa: BLE001
                if primary_error is None:
                    raise PublishError(f"FTPS close failed: {exc}") from exc
                logger.warning("[alwaysdata] FTPS close also failed: %s", exc)

    for filename in bundle.upload_order:
        verify_public_file(config, filename, bundle.files[filename], fetcher, sleeper, logger)
    logger.info(
        "[alwaysdata] primary HTTPS readback matched all %d files at %s",
        len(bundle.upload_order),
        config.public_base_url.rstrip("/"),
    )
    return bundle


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dist", default="dist", type=Path, help="finalized release directory")
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(message)s", stream=sys.stdout)
    try:
        config = UploadConfig.from_env(os.environ)
        publish_release(args.dist, config)
    except (PublishError, OSError) as exc:
        print(f"[alwaysdata] ERROR: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
