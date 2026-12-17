from __future__ import annotations

import base64
import hashlib
import io
import json
import logging
import sys
import tempfile
import threading
import unittest
from dataclasses import replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import MagicMock, patch
from urllib.parse import unquote, urlsplit

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.make_checksums import write_checksums
from scripts.publish_alwaysdata import (
    FTPSClient,
    PublishError,
    UploadConfig,
    load_release,
    publish_release,
)

VERSION = "0.1.0-m1.7"
STAMP = "2026-12-17T05:00:00Z"
PASSWORD = "test-only-super-private-PASSWORD"


class _Handler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802 - stdlib handler API
        pathname = unquote(urlsplit(self.path).path.lstrip("/"))
        self.server.hits.append(pathname)  # type: ignore[attr-defined]
        data = self.server.files.get(pathname)  # type: ignore[attr-defined]
        if data is None:
            self.send_response(404)
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *_args: object) -> None:
        return


class FakeTransport:
    def __init__(self, files: dict[str, bytes], events: list[str], *, fail_upload: str | None = None, corrupt_read: str | None = None):
        self.files = files
        self.events = events
        self.fail_upload = fail_upload
        self.corrupt_read = corrupt_read

    def open(self) -> None:
        self.events.append("open")

    def put_staged(self, filename: str, data: bytes) -> None:
        self.events.append(f"put:{filename}")
        if filename == self.fail_upload:
            raise OSError("simulated upload failure")
        self.files[filename] = bytes(data)

    def get(self, filename: str) -> bytes:
        self.events.append(f"get:{filename}")
        if filename == self.corrupt_read:
            return b"simulated-corruption"
        return self.files[filename]

    def close(self) -> None:
        self.events.append("close")


class UploadValidationTests(unittest.TestCase):
    def test_from_env_requires_both_credentials_and_hides_password_repr(self) -> None:
        for env in ({}, {"ALWAYSDATA_FTP_USER": "alice"}, {"ALWAYSDATA_FTP_USER": "alice", "ALWAYSDATA_FTP_PASSWORD": ""}):
            with self.subTest(env=env):
                with self.assertRaises(PublishError):
                    UploadConfig.from_env(env)
        config = UploadConfig.from_env({"ALWAYSDATA_FTP_USER": "alice", "ALWAYSDATA_FTP_PASSWORD": PASSWORD})
        self.assertEqual(config.host, "ftp-guitu.alwaysdata.net")
        self.assertEqual(config.port, 21)
        self.assertEqual(config.remote_dir, "www")
        self.assertEqual(config.public_base_url, "https://guitu.alwaysdata.net")
        self.assertNotIn(PASSWORD, repr(config))
        self.assertNotIn(PASSWORD, str(config))

    def test_from_env_parses_overrides_and_rejects_bad_values(self) -> None:
        config = UploadConfig.from_env(
            {
                "ALWAYSDATA_FTP_USER": "alice",
                "ALWAYSDATA_FTP_PASSWORD": PASSWORD,
                "ALWAYSDATA_FTP_HOST": "ftp.example.test",
                "ALWAYSDATA_FTP_PORT": "990",
                "ALWAYSDATA_REMOTE_DIR": "www/vpshub",
                "PUBLIC_BASE_URL": "https://cdn.example.test/vpshub/",
            }
        )
        self.assertEqual((config.host, config.port, config.remote_dir), ("ftp.example.test", 990, "www/vpshub"))
        self.assertEqual(config.public_base_url, "https://cdn.example.test/vpshub/")
        base = {"ALWAYSDATA_FTP_USER": "alice", "ALWAYSDATA_FTP_PASSWORD": PASSWORD}
        for key, value in (("ALWAYSDATA_FTP_PORT", "not-a-port"), ("ALWAYSDATA_FTP_PORT", "70000"), ("ALWAYSDATA_REMOTE_DIR", "../www"), ("ALWAYSDATA_REMOTE_DIR", "/www"), ("PUBLIC_BASE_URL", "http://guitu.alwaysdata.net"), ("PUBLIC_BASE_URL", "ftp://guitu.alwaysdata.net"), ("PUBLIC_BASE_URL", "https://user:pass@guitu.alwaysdata.net")):
            with self.subTest(key=key, value=value):
                with self.assertRaises(PublishError):
                    UploadConfig.from_env({**base, key: value})

    def test_config_rejects_unsafe_remote_paths_and_non_https_public_source(self) -> None:
        for bad in ("www/../x", "www//x", "www/./x", "www\\x", "www\x00x"):
            with self.subTest(remote=bad):
                with self.assertRaises(PublishError):
                    UploadConfig("localhost", 21, "alice", PASSWORD, remote_dir=bad)
        for bad_url in ("http://guitu.alwaysdata.net", "https://u:p@guitu.alwaysdata.net", "https://guitu.alwaysdata.net/?q=1", "file:///tmp/x"):
            with self.subTest(url=bad_url):
                with self.assertRaises(PublishError):
                    UploadConfig("localhost", 21, "alice", PASSWORD, public_base_url=bad_url)
        for good_url in ("http://127.0.0.1:8080", "http://localhost:9000", "https://guitu.alwaysdata.net"):
            config = UploadConfig("localhost", 21, "alice", PASSWORD, public_base_url=good_url)
            self.assertEqual(config.public_base_url, good_url)


class AlwaysdataPublishTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(prefix="vpshub-publish-test-")
        self.addCleanup(self.temp.cleanup)
        self.dist = Path(self.temp.name) / "dist"
        self.dist.mkdir()
        self.assets = {
            "amd64": (f"vpshub-{VERSION}-linux-amd64", b"\x7fELF-amd64-panel-payload"),
            "arm64": (f"vpshub-{VERSION}-linux-arm64", b"\x7fELF-arm64-panel-payload-with-more-bytes"),
        }
        for filename, data in self.assets.values():
            (self.dist / filename).write_bytes(data)
        manifest = {
            "schema_version": 1,
            "snapshot_tag": "registry-v1",
            "sequence": 7,
            "issued_at": STAMP,
            "synced_at": STAMP,
            "packages": [
                {
                    "slug": "vpshub",
                    "display_name": "VPS Hub",
                    "repo": "meijia115/2027vpshub",
                    "version": VERSION,
                    "policy": "semver",
                    "upgrade": True,
                    "synced_at": STAMP,
                    "assets": {
                        arch: {
                            "filename": filename,
                            "sha256": hashlib.sha256(data).hexdigest(),
                            "size": len(data),
                        }
                        for arch, (filename, data) in self.assets.items()
                    },
                }
            ],
        }
        self.manifest = manifest
        self.manifest_path = self.dist / "deps-manifest.json"
        self.manifest_path.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")
        # Uploader checks canonical signature shape/inventory, while Node's real
        # Ed25519 verification is tested separately with ephemeral keys.
        self.signature_text = base64.b64encode(bytes(range(64))).decode("ascii") + "\n"
        (self.dist / "deps-manifest.sig").write_text(self.signature_text, encoding="ascii", newline="\n")
        write_checksums(self.dist)
        self.bundle = load_release(self.dist)
        self.files: dict[str, bytes] = {}
        self.hits: list[str] = []
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.server.files = self.files  # type: ignore[attr-defined]
        self.server.hits = self.hits  # type: ignore[attr-defined]
        self.server_thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.server_thread.start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.config = UploadConfig(
            host="ftp.invalid",
            port=21,
            user="test-user",
            password=PASSWORD,
            remote_dir="www",
            public_base_url=f"http://127.0.0.1:{self.server.server_address[1]}",
            public_verify_attempts=2,
            public_verify_delay=0,
        )
        self.log_stream = io.StringIO()
        self.logger = logging.getLogger(f"vpshub-test-{id(self)}")
        self.logger.handlers.clear()
        handler = logging.StreamHandler(self.log_stream)
        handler.setFormatter(logging.Formatter("%(levelname)s:%(message)s"))
        self.logger.addHandler(handler)
        self.logger.setLevel(logging.INFO)
        self.logger.propagate = False

    def test_success_uploads_assets_first_signature_before_manifest_and_sums_last(self) -> None:
        events: list[str] = []
        expected_order = (
            self.assets["amd64"][0],
            self.assets["arm64"][0],
            "deps-manifest.sig",
            "deps-manifest.json",
            "SHA256SUMS",
        )
        self.assertEqual(self.bundle.upload_order, expected_order)

        def factory(config: UploadConfig) -> FakeTransport:
            return FakeTransport(self.files, events)

        def unexpected_sleep(seconds: float) -> None:
            raise AssertionError(f"no retry sleep expected, got {seconds}")

        returned = publish_release(
            self.dist,
            self.config,
            transport_factory=factory,
            sleeper=unexpected_sleep,
            logger=self.logger,
        )
        self.assertEqual(returned.upload_order, expected_order)
        expected_events = ["open"]
        for filename in expected_order:
            expected_events.extend([f"put:{filename}", f"get:{filename}"])
        expected_events.append("close")
        self.assertEqual(events, expected_events)
        self.assertEqual(set(self.files), set(expected_order))
        self.assertEqual(self.hits, list(expected_order))
        for filename in expected_order:
            self.assertEqual(self.files[filename], self.bundle.files[filename])
        self.assertIn("primary HTTPS readback matched all 5 files", self.log_stream.getvalue())
        self.assertNotIn(PASSWORD, self.log_stream.getvalue())
        self.assertNotIn("test-only", self.log_stream.getvalue())

    def test_ftps_final_readback_mismatch_fails_without_publishing_manifest(self) -> None:
        events: list[str] = []
        first = self.assets["amd64"][0]
        with self.assertRaisesRegex(PublishError, f"FTPS readback mismatch for {first}"):
            publish_release(
                self.dist,
                self.config,
                transport_factory=lambda _cfg: FakeTransport(self.files, events, corrupt_read=first),
                logger=self.logger,
            )
        self.assertEqual(events, ["open", f"put:{first}", f"get:{first}", "close"])
        self.assertEqual(self.hits, [])
        self.assertNotIn("deps-manifest.json", self.files)
        self.assertNotIn("SHA256SUMS", self.files)

    def test_upload_failure_closes_transport_skips_sums_and_public_readback(self) -> None:
        events: list[str] = []
        first = self.assets["amd64"][0]
        second = self.assets["arm64"][0]
        with self.assertRaisesRegex(PublishError, "FTPS upload failed for deps-manifest.json"):
            publish_release(
                self.dist,
                self.config,
                transport_factory=lambda _cfg: FakeTransport(self.files, events, fail_upload="deps-manifest.json"),
                logger=self.logger,
            )
        self.assertEqual(
            events,
            [
                "open",
                f"put:{first}",
                f"get:{first}",
                f"put:{second}",
                f"get:{second}",
                "put:deps-manifest.sig",
                "get:deps-manifest.sig",
                "put:deps-manifest.json",
                "close",
            ],
        )
        self.assertEqual(self.hits, [])
        self.assertNotIn("SHA256SUMS", self.files)
        self.assertNotIn(PASSWORD, self.log_stream.getvalue())

    def test_public_readback_retries_transient_failure_then_succeeds(self) -> None:
        events: list[str] = []
        calls: list[str] = []
        sleeps: list[float] = []
        config = replace(self.config, public_verify_attempts=3, public_verify_delay=0.25)
        expected_order = self.bundle.upload_order

        def flaky_fetch(url: str, expected_size: int, timeout: float) -> bytes:
            self.assertGreater(timeout, 0)
            self.assertIn("verify=", url)
            filename = unquote(urlsplit(url).path.rsplit("/", 1)[-1])
            calls.append(filename)
            if len(calls) <= 2:
                raise OSError("simulated temporary upstream delay")
            data = self.bundle.files[filename]
            self.assertEqual(expected_size, len(data))
            return data

        publish_release(
            self.dist,
            config,
            transport_factory=lambda _cfg: FakeTransport(self.files, events),
            fetcher=flaky_fetch,
            sleeper=sleeps.append,
            logger=self.logger,
        )
        self.assertEqual(calls[:3], [expected_order[0]] * 3)
        self.assertEqual(calls[3:], list(expected_order[1:]))
        self.assertEqual(sleeps, [0.25, 0.25])
        self.assertEqual(events[-1], "close")
        self.assertIn("public readback not ready", self.log_stream.getvalue())

    def test_public_readback_mismatch_exhausts_retries_and_fails(self) -> None:
        events: list[str] = []
        calls: list[str] = []
        sleeps: list[float] = []
        config = replace(self.config, public_verify_attempts=3, public_verify_delay=0.5)

        def wrong_fetch(url: str, expected_size: int, timeout: float) -> bytes:
            calls.append(url)
            return b"different-from-signed-release"

        with self.assertRaisesRegex(PublishError, "primary HTTPS readback failed"):
            publish_release(
                self.dist,
                config,
                transport_factory=lambda _cfg: FakeTransport(self.files, events),
                fetcher=wrong_fetch,
                sleeper=sleeps.append,
                logger=self.logger,
            )
        self.assertEqual(len(calls), 3)
        self.assertEqual(sleeps, [0.5, 0.5])
        self.assertEqual(events[-1], "close")
        self.assertIn("content does not match", self.log_stream.getvalue())
        self.assertNotIn(PASSWORD, self.log_stream.getvalue())

    def test_local_bundle_validation_is_fail_closed(self) -> None:
        self.assertEqual(len(self.bundle.asset_names), 2)
        first = self.assets["amd64"][0]
        original = (self.dist / first).read_bytes()
        (self.dist / first).write_bytes(bytes([original[0] ^ 1]) + original[1:])
        with self.assertRaisesRegex(PublishError, "does not match manifest hash/size"):
            load_release(self.dist)
        (self.dist / first).write_bytes(original)
        self.assertEqual(len(load_release(self.dist).files), 5)

    def test_checksum_inventory_and_signature_format_errors_fail_before_upload(self) -> None:
        sums_path = self.dist / "SHA256SUMS"
        good_sums = sums_path.read_bytes()
        sums_path.write_bytes(good_sums + (b"0" * 64 + b"  ghost.bin\n"))
        with self.assertRaisesRegex(PublishError, "do not exactly match"):
            load_release(self.dist)
        changed = good_sums.replace(hashlib.sha256(self.manifest_path.read_bytes()).hexdigest().encode(), b"0" * 64, 1)
        sums_path.write_bytes(changed)
        with self.assertRaisesRegex(PublishError, "digest mismatch"):
            load_release(self.dist)
        sums_path.write_bytes(good_sums)
        self.assertEqual(len(load_release(self.dist).files), 5)

        sig_path = self.dist / "deps-manifest.sig"
        original_sig = sig_path.read_bytes()
        sig_path.write_bytes(b"not base64!\n")
        with self.assertRaisesRegex(PublishError, "canonical"):
            load_release(self.dist)
        sig_path.write_bytes(original_sig)

        self.manifest_path.write_bytes(b'{"schema_version":1,"schema_version":1}\n')
        with self.assertRaisesRegex(PublishError, "duplicate JSON key"):
            load_release(self.dist)

    def test_missing_asset_is_rejected_before_upload(self) -> None:
        (self.dist / self.assets["arm64"][0]).unlink()
        with self.assertRaisesRegex(PublishError, "missing"):
            load_release(self.dist)

    def test_ftps_transport_uses_explicit_tls_before_login_and_encrypts_data(self) -> None:
        config = replace(self.config, host="ftp.example.test", public_base_url="https://guitu.alwaysdata.net")
        with patch("scripts.publish_alwaysdata.ftplib.FTP_TLS") as ftp_tls:
            ftp = ftp_tls.return_value
            client = FTPSClient(config)
            client.open()
            names = [call[0] for call in ftp.method_calls]
            self.assertEqual(names[:6], ["connect", "auth", "login", "prot_p", "set_pasv", "cwd"])
            ftp.connect.assert_called_once_with("ftp.example.test", 21)
            ftp.login.assert_called_once_with("test-user", PASSWORD)
            ftp.prot_p.assert_called_once_with()
            ftp.cwd.assert_called_once_with("www")
            context = ftp_tls.call_args.kwargs["context"]
            self.assertEqual(context.verify_mode, 2)  # ssl.CERT_REQUIRED
            self.assertTrue(context.check_hostname)
            self.assertGreaterEqual(context.minimum_version, __import__("ssl").TLSVersion.TLSv1_2)

            client.put_staged("artifact.bin", b"payload")
            store_cmd, source = ftp.storbinary.call_args.args[:2]
            self.assertTrue(store_cmd.startswith("STOR .vpshub-upload-"))
            self.assertTrue(store_cmd.endswith("-artifact.bin.part"))
            self.assertEqual(source.read(), b"payload")
            temp_name = store_cmd.split(" ", 1)[1]
            ftp.rename.assert_called_once_with(temp_name, "artifact.bin")

            def mock_retr(_cmd: str, callback, blocksize: int = 8192) -> None:
                callback(b"remote-payload")

            ftp.retrbinary.side_effect = mock_retr
            self.assertEqual(client.get("artifact.bin"), b"remote-payload")
            ftp.retrbinary.assert_called_once()
            client.close()
            ftp.quit.assert_called_once_with()
            client.close()  # idempotent
            ftp.quit.assert_called_once_with()


if __name__ == "__main__":
    unittest.main()
