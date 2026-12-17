from __future__ import annotations

import copy
import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
for candidate in (ROOT, HERE):
    if str(candidate) not in sys.path:
        sys.path.insert(0, str(candidate))

from scripts.collect_upstream import (  # noqa: E402
    ARCHES,
    CADDY_SPEC,
    XRAY_SPEC,
    CollectionError,
    RetryableFetchError,
    FatalFetchError,
    collect_release_assets,
)
from scripts.combine_plans import combine_plans, main as combine_main  # noqa: E402
from m4_fixtures import (  # noqa: E402
    CADDY_TAG,
    XRAY_TAG,
    FakeUpstream,
    clone_release,
    make_fake_upstream,
    sha256_hex,
)

FAKE_TOKEN = "fixture-token-not-a-real-secret"


class UpstreamCollectorTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(prefix="vpshub-collect-test-")
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.out = self.base / "dist"
        self.plan = self.base / ".work" / "upstream-plan.json"
        self.report = self.base / ".work" / "upstream-report.json"

    def collect(self, fake: FakeUpstream, **overrides):
        messages: list[str] = []
        kwargs = {
            "report_path": self.report,
            "fetch": fake.fetch,
            "token": FAKE_TOKEN,
            "sleep": fake.sleep,
            "logger": messages.append,
            "timeout": 5.0,
            "attempts": 4,
            "backoff": 0.25,
            "max_backoff": 3.0,
        }
        kwargs.update(overrides)
        plan = collect_release_assets(self.out, self.plan, **kwargs)
        return plan, messages

    def assert_clean_failure(self) -> None:
        self.assertFalse(self.plan.exists(), "a failed collection must not leave a plan")
        self.assertFalse(self.report.exists(), "a failed collection must not leave a report")
        self.assertEqual(list(self.base.glob(".upstream-collect-*")), [])
        self.assertEqual(list(self.base.rglob("*.tmp")), [])

    def set_asset_payload(self, fake: FakeUpstream, slug: str, asset_name: str, data: bytes) -> None:
        """Replace a fixture release asset consistently (metadata size, optional digest, bytes)."""
        release = clone_release(fake, slug)
        for asset in release["assets"]:
            if asset["name"] == asset_name:
                asset["size"] = len(data)
                if "digest" in asset:
                    asset["digest"] = "sha256:" + sha256_hex(data)
        fake.set_release(slug, release)
        fake.set_bytes(fake.download_url(slug, asset_name), data)

    def test_collects_current_latest_tags_and_both_arches_for_xray_and_caddy(self) -> None:
        fake = make_fake_upstream()
        plan, messages = self.collect(fake)
        self.assertEqual(list(plan), ["snapshot_tag", "packages"])
        self.assertEqual(plan["snapshot_tag"], "registry-v1")
        self.assertEqual([p["slug"] for p in plan["packages"]], ["xray", "caddy"])

        xray, caddy = plan["packages"]
        self.assertEqual(xray["repo"], "XTLS/Xray-core")
        self.assertEqual(xray["version"], XRAY_TAG)
        self.assertEqual(xray["policy"], "latest")
        self.assertIs(xray["upgrade"], True)
        self.assertEqual(
            xray["assets"],
            {
                "amd64": {"filename": f"xray-{XRAY_TAG}-linux-amd64.zip"},
                "arm64": {"filename": f"xray-{XRAY_TAG}-linux-arm64.zip"},
            },
        )
        self.assertEqual(caddy["repo"], "caddyserver/caddy")
        self.assertEqual(caddy["version"], CADDY_TAG)
        self.assertEqual(caddy["policy"], "latest")
        self.assertIs(caddy["upgrade"], False)
        self.assertEqual(
            caddy["assets"],
            {
                "amd64": {"filename": f"caddy-{CADDY_TAG}-linux-amd64.tar.gz"},
                "arm64": {"filename": f"caddy-{CADDY_TAG}-linux-arm64.tar.gz"},
            },
        )
        self.assertEqual(set(xray["assets"]), {"amd64", "arm64"})
        self.assertEqual(set(caddy["assets"]), {"amd64", "arm64"})

        for slug in ("xray", "caddy"):
            for arch in ARCHES:
                asset = next(p for p in plan["packages"] if p["slug"] == slug)["assets"][arch]
                path = self.out / asset["filename"]
                data = path.read_bytes()
                self.assertEqual(data, fake.archive(slug, arch))
                self.assertEqual(path.stat().st_size, len(data))

        # Only the official API and the exact required GitHub release downloads were requested.
        hosts = []
        for request in fake.requests:
            url = request["url"]
            hosts.append("api.github.com" if url.startswith("https://api.github.com/") else "github.com")
            if url.startswith("https://api.github.com/"):
                self.assertEqual(request["headers"].get("Authorization"), f"Bearer {FAKE_TOKEN}")
            else:
                self.assertNotIn("Authorization", request["headers"], "token must not leak to asset hosts")
        self.assertEqual(hosts.count("api.github.com"), 2)
        self.assertEqual(hosts.count("github.com"), 7)  # 4 archives + 2 .dgst + 1 checksums.txt
        requested_urls = "\n".join(request["url"] for request in fake.requests)
        for decoy in (
            "Xray-linux-arm64.zip\n",
            "windows_amd64.zip",
            "linux_armv7.tar.gz",
            "checksums.txt.sig",
            "tar.gz.sig",
        ):
            self.assertNotIn(decoy, requested_urls + "\n")

        report = json.loads(self.report.read_text(encoding="utf-8"))
        report_packages = {p["slug"]: p for p in report["packages"]}
        self.assertEqual(report_packages["xray"]["version"], XRAY_TAG)
        self.assertEqual(report_packages["caddy"]["version"], CADDY_TAG)
        for slug in ("xray", "caddy"):
            for arch in ARCHES:
                entry = report_packages[slug]["assets"][arch]
                expected_bytes = fake.archive(slug, arch)
                self.assertEqual(entry["sha256"], sha256_hex(expected_bytes))
                self.assertEqual(entry["size"], len(expected_bytes))
                self.assertIn("github-api-sha256", entry["verified_digests"])
                self.assertTrue(entry["upstream_name"].startswith("Xray-" if slug == "xray" else "caddy_"))
        self.assertIn("dgst-sha2-256", report_packages["xray"]["assets"]["amd64"]["verified_digests"])
        self.assertIn("dgst-sha2-512", report_packages["xray"]["assets"]["arm64"]["verified_digests"])
        self.assertEqual(
            report_packages["xray"]["checksum_sources"],
            ["Xray-linux-64.zip.dgst", "Xray-linux-arm64-v8a.zip.dgst"],
        )
        self.assertEqual(report_packages["caddy"]["checksum_sources"], [f"caddy_{CADDY_TAG[1:]}_checksums.txt"])
        self.assertIn("checksums-sha512", report_packages["caddy"]["assets"]["amd64"]["verified_digests"])
        self.assertTrue(any("xray v" in message or "xray: official" in message for message in messages))
        self.assertEqual(list(self.base.rglob("*.tmp")), [])
        self.assertTrue(self.plan.read_bytes().endswith(b"\n"))
        self.assertTrue(self.report.read_bytes().endswith(b"\n"))

    def test_versions_are_resolved_dynamically_not_pinned(self) -> None:
        fake = make_fake_upstream(xray_tag="v9.8.7", caddy_tag="v3.4.5")
        plan, _ = self.collect(fake)
        xray, caddy = plan["packages"]
        self.assertEqual(xray["version"], "v9.8.7")
        self.assertEqual(caddy["version"], "v3.4.5")
        self.assertEqual(xray["assets"]["amd64"]["filename"], "xray-v9.8.7-linux-amd64.zip")
        self.assertEqual(caddy["assets"]["arm64"]["filename"], "caddy-v3.4.5-linux-arm64.tar.gz")
        self.assertEqual((self.out / "xray-v9.8.7-linux-amd64.zip").read_bytes(), fake.archive("xray", "amd64"))

    def test_upstream_published_digests_suffice_when_api_digest_is_absent(self) -> None:
        fake = make_fake_upstream(api_digests=False)
        plan, _ = self.collect(fake)
        report = json.loads(self.report.read_text(encoding="utf-8"))
        for package in report["packages"]:
            for arch in ARCHES:
                verified = package["assets"][arch]["verified_digests"]
                self.assertFalse(any(item.startswith("github-api-") for item in verified))
                if package["slug"] == "xray":
                    self.assertIn("dgst-sha2-256", verified)
                else:
                    self.assertIn("checksums-sha512", verified)
        self.assertEqual([p["slug"] for p in plan["packages"]], ["xray", "caddy"])

    def test_rejects_missing_or_wrongly_named_arch_assets_without_partial_output(self) -> None:
        def without_asset(slug: str, asset_name: str) -> FakeUpstream:
            fake = make_fake_upstream()
            release = clone_release(fake, slug)
            release["assets"] = [a for a in release["assets"] if a["name"] != asset_name]
            fake.set_release(slug, release)
            return fake

        subcases = [
            ("xray missing arm64", without_asset("xray", "Xray-linux-arm64-v8a.zip"), "required official asset 'Xray-linux-arm64-v8a.zip' is missing"),
            ("xray missing amd64", without_asset("xray", "Xray-linux-64.zip"), "required official asset 'Xray-linux-64.zip' is missing"),
            ("caddy missing arm64", without_asset("caddy", f"caddy_{CADDY_TAG[1:]}_linux_arm64.tar.gz"), "is missing"),
            ("caddy missing amd64", without_asset("caddy", f"caddy_{CADDY_TAG[1:]}_linux_amd64.tar.gz"), "is missing"),
        ]
        for name, fake, pattern in subcases:
            with self.subTest(name=name):
                self.setUp()
                with self.assertRaisesRegex(CollectionError, pattern):
                    self.collect(fake)
                self.assert_clean_failure()
                self.assertFalse(self.out.exists() and any(self.out.iterdir()))

        # Wrong naming: arm64 without the -v8a suffix, and a non-official amd64 alias.
        fake = make_fake_upstream()
        release = clone_release(fake, "xray")
        for asset in release["assets"]:
            if asset["name"] == "Xray-linux-arm64-v8a.zip":
                asset["name"] = "Xray-linux-arm64.zip"
                asset["browser_download_url"] = asset["browser_download_url"].replace(
                    "Xray-linux-arm64-v8a.zip", "Xray-linux-arm64.zip"
                )
        fake.set_release("xray", release)
        with self.assertRaisesRegex(CollectionError, "Xray-linux-arm64-v8a.zip.*missing"):
            self.collect(fake)
        self.assert_clean_failure()

        fake = make_fake_upstream()
        release = clone_release(fake, "caddy")
        for asset in release["assets"]:
            if asset["name"].endswith("_linux_amd64.tar.gz"):
                asset["name"] = f"caddy_{CADDY_TAG[1:]}_linux_x86_64.tar.gz"
        fake.set_release("caddy", release)
        with self.assertRaisesRegex(CollectionError, "linux_amd64.tar.gz.*missing"):
            self.collect(fake)
        self.assert_clean_failure()

    def test_rejects_duplicate_asset_names_and_untrusted_download_urls(self) -> None:
        fake = make_fake_upstream()
        release = clone_release(fake, "xray")
        duplicate = next(a for a in release["assets"] if a["name"] == "Xray-linux-64.zip")
        release["assets"].append(copy.deepcopy(duplicate))
        fake.set_release("xray", release)
        with self.assertRaisesRegex(CollectionError, "appears more than once"):
            self.collect(fake)
        self.assert_clean_failure()

        fake = make_fake_upstream()
        release = clone_release(fake, "caddy")
        for asset in release["assets"]:
            if asset["name"] == f"caddy_{CADDY_TAG[1:]}_linux_arm64.tar.gz":
                asset["browser_download_url"] = asset["browser_download_url"].replace(
                    "https://github.com/caddyserver/caddy/", "https://mirror.example/caddy/"
                )
        fake.set_release("caddy", release)
        with self.assertRaisesRegex(CollectionError, "official GitHub release URL"):
            self.collect(fake)
        self.assert_clean_failure()

    def test_rejects_prerelease_draft_and_non_semver_latest_release(self) -> None:
        for field, value, pattern in (
            ("prerelease", True, "prerelease or draft"),
            ("draft", True, "prerelease or draft"),
            ("tag_name", "latest", "stable semantic version"),
            ("tag_name", "v1.2", "stable semantic version"),
        ):
            with self.subTest(field=field, value=value):
                self.setUp()
                fake = make_fake_upstream()
                release = clone_release(fake, "xray")
                release[field] = value
                fake.set_release("xray", release)
                with self.assertRaisesRegex(CollectionError, pattern):
                    self.collect(fake)
                self.assert_clean_failure()

    def test_rejects_upstream_digest_mismatches_for_each_package(self) -> None:
        cases = []
        # Xray .dgst SHA2-256 mismatch, with API digest disabled so the .dgst rule is exercised.
        fake = make_fake_upstream(api_digests=False)
        dgst_url = fake.download_url("xray", "Xray-linux-64.zip.dgst")
        dgst = fake.digest_files["Xray-linux-64.zip.dgst"].decode("ascii")
        tampered = next(line for line in dgst.splitlines() if line.startswith("SHA2-256="))
        fake.set_bytes(dgst_url, dgst.replace(tampered, "SHA2-256= " + "0" * 64).encode("ascii"))
        cases.append(("xray dgst sha256", fake, "xray v1.26.11 amd64: upstream SHA-256 mismatch"))

        # Caddy checksums.txt SHA-512 mismatch.
        fake = make_fake_upstream(api_digests=False)
        checksum_name = f"caddy_{CADDY_TAG[1:]}_checksums.txt"
        text = fake.digest_files[checksum_name].decode("ascii")
        lines = []
        for line in text.splitlines():
            if line.endswith(f"_linux_amd64.tar.gz"):
                line = "f" * 128 + line[128:]
            lines.append(line)
        fake.set_bytes(fake.download_url("caddy", checksum_name), ("\n".join(lines) + "\n").encode("ascii"))
        cases.append(("caddy checksums sha512", fake, "caddy v2.11.9 amd64: upstream SHA-512 mismatch"))

        # GitHub API digest mismatch with otherwise valid upstream checksum files.
        for slug, arch, asset_name in (
            ("xray", "amd64", "Xray-linux-64.zip"),
            ("caddy", "arm64", f"caddy_{CADDY_TAG[1:]}_linux_arm64.tar.gz"),
        ):
            fake = make_fake_upstream()
            original = fake.archive(slug, arch)
            changed = bytes([original[0] ^ 0xFF]) + original[1:]  # same size, different hash
            fake.set_bytes(fake.download_url(slug, asset_name), changed)
            cases.append((f"{slug} API digest", fake, "GitHub API sha256 digest mismatch"))

        for name, fake, pattern in cases:
            with self.subTest(name=name):
                self.setUp()
                with self.assertRaisesRegex(CollectionError, pattern):
                    self.collect(fake)
                self.assert_clean_failure()
                self.assertFalse(self.out.exists() and any(self.out.iterdir()))

    def test_rejects_missing_or_malformed_upstream_digest_evidence(self) -> None:
        # Xray digest file without SHA2-256 is not accepted.
        fake = make_fake_upstream(api_digests=False)
        name = "Xray-linux-arm64-v8a.zip.dgst"
        text = fake.digest_files[name].decode("ascii")
        lines = [line for line in text.splitlines() if not line.startswith("SHA2-256=")]
        self.set_asset_payload(fake, "xray", name, ("\n".join(lines) + "\n").encode("ascii"))
        with self.assertRaisesRegex(CollectionError, "no SHA2-256 entry"):
            self.collect(fake)
        self.assert_clean_failure()

        # Caddy checksum file missing an architecture entry is rejected.
        fake = make_fake_upstream(api_digests=False)
        checksum_name = f"caddy_{CADDY_TAG[1:]}_checksums.txt"
        text = fake.digest_files[checksum_name].decode("ascii")
        kept = "\n".join(
            line for line in text.splitlines() if not line.endswith("_linux_arm64.tar.gz")
        ) + "\n"
        self.set_asset_payload(fake, "caddy", checksum_name, kept.encode("ascii"))
        with self.assertRaisesRegex(CollectionError, "no entry for 'caddy_.*linux_arm64.tar.gz'"):
            self.collect(fake)
        self.assert_clean_failure()

        # Unknown/malformed line format fails loudly rather than being skipped.
        fake = make_fake_upstream(api_digests=False)
        self.set_asset_payload(fake, "caddy", checksum_name, b"not a checksum line\n")
        with self.assertRaisesRegex(CollectionError, "unexpected upstream SHA-512 checksum line format"):
            self.collect(fake)
        self.assert_clean_failure()

    def test_retries_rate_limit_and_server_errors_then_succeeds(self) -> None:
        fake = make_fake_upstream()
        api_url = fake.api_url("xray")
        release_bytes = fake.routes[api_url][0]
        fake.routes[api_url] = [
            RetryableFetchError("HTTP 429 for /repos/XTLS/Xray-core/releases/latest (rate limited)", status=429, rate_limited=True, retry_after=0.75),
            RetryableFetchError("HTTP 503 for /repos/XTLS/Xray-core/releases/latest", status=503),
            release_bytes,
        ]
        plan, messages = self.collect(fake)
        self.assertEqual([p["slug"] for p in plan["packages"]], ["xray", "caddy"])
        self.assertEqual(len(fake.requests_to("/repos/XTLS/Xray-core/releases/latest")), 3)
        self.assertEqual(fake.sleeps[0], 0.75)  # Retry-After honoured (and capped)
        self.assertEqual(fake.sleeps[1], 0.5)  # exponential backoff for the 503
        self.assertTrue(any("retry" in message and "429" in message for message in messages))
        self.assertTrue(any("retry" in message and "503" in message for message in messages))

    def test_retries_transient_network_error_on_archive_download(self) -> None:
        fake = make_fake_upstream()
        archive_name = f"caddy_{CADDY_TAG[1:]}_linux_amd64.tar.gz"
        url = fake.download_url("caddy", archive_name)
        success = fake.routes[url][0]
        fake.routes[url] = [
            RetryableFetchError("network error for official archive: ConnectionResetError: reset by peer"),
            success,
        ]
        plan, _ = self.collect(fake)
        self.assertEqual(plan["packages"][1]["assets"]["amd64"]["filename"], f"caddy-{CADDY_TAG}-linux-amd64.tar.gz")
        self.assertEqual(len(fake.requests_to(archive_name)), 2)
        self.assertEqual(len(fake.sleeps), 1)

    def test_retry_exhaustion_and_non_retryable_404_fail_cleanly(self) -> None:
        fake = make_fake_upstream()
        api_url = fake.api_url("xray")
        fake.routes[api_url] = [
            RetryableFetchError("HTTP 503 for metadata", status=503, retry_after=None)
        ] * 3
        with self.assertRaisesRegex(CollectionError, r"failed after 3 attempts: HTTP 503"):
            self.collect(fake, attempts=3)
        self.assertEqual(len(fake.requests_to("/repos/XTLS/Xray-core/releases/latest")), 3)
        self.assertEqual(len(fake.sleeps), 2)
        self.assert_clean_failure()

        self.setUp()
        fake = make_fake_upstream()
        archive_name = f"caddy_{CADDY_TAG[1:]}_linux_arm64.tar.gz"
        fake.routes[fake.download_url("caddy", archive_name)] = []
        with self.assertRaisesRegex(CollectionError, "HTTP 404"):
            self.collect(fake)
        self.assertEqual(len(fake.requests_to(archive_name)), 1)
        self.assertEqual(fake.sleeps, [])
        self.assert_clean_failure()

    def test_failed_second_package_cleans_staged_first_package_and_keeps_unrelated_files(self) -> None:
        self.out.mkdir(parents=True)
        (self.out / "keep-panel-file.bin").write_bytes(b"existing-panel-asset")
        fake = make_fake_upstream()
        archive_name = f"caddy_{CADDY_TAG[1:]}_linux_arm64.tar.gz"
        fake.routes[fake.download_url("caddy", archive_name)] = []
        with self.assertRaisesRegex(CollectionError, "HTTP 404"):
            self.collect(fake)
        self.assertEqual(sorted(p.name for p in self.out.iterdir()), ["keep-panel-file.bin"])
        self.assertEqual((self.out / "keep-panel-file.bin").read_bytes(), b"existing-panel-asset")
        self.assert_clean_failure()

    def test_refuses_to_overwrite_a_different_existing_release_file(self) -> None:
        fake = make_fake_upstream()
        self.out.mkdir(parents=True)
        existing = self.out / f"xray-{XRAY_TAG}-linux-amd64.zip"
        existing.write_bytes(b"some other bytes")
        with self.assertRaisesRegex(CollectionError, "refusing to overwrite existing different release file"):
            self.collect(fake)
        self.assertEqual(existing.read_bytes(), b"some other bytes")
        self.assertEqual(sorted(p.name for p in self.out.iterdir()), [existing.name])
        self.assert_clean_failure()


class CombinePlansTests(unittest.TestCase):
    def test_combine_preserves_order_and_requires_unique_slugs_and_matching_snapshot(self) -> None:
        base = {
            "snapshot_tag": "registry-v1",
            "packages": [{"slug": "vpshub", "assets": {"amd64": {"filename": "a"}}}, {"slug": "vpshub-installer"}],
        }
        extra = {"snapshot_tag": "registry-v1", "packages": [{"slug": "xray"}, {"slug": "caddy"}]}
        combined = combine_plans([copy.deepcopy(base), copy.deepcopy(extra)])
        self.assertEqual(
            [p["slug"] for p in combined["packages"]],
            ["vpshub", "vpshub-installer", "xray", "caddy"],
        )
        duplicate = {"snapshot_tag": "registry-v1", "packages": [{"slug": "xray"}]}
        with self.assertRaisesRegex(ValueError, "duplicate package slug"):
            combine_plans([base, extra, duplicate])
        wrong_tag = {"snapshot_tag": "registry-v2", "packages": [{"slug": "xray"}]}
        with self.assertRaisesRegex(ValueError, "does not match"):
            combine_plans([base, wrong_tag])
        for bad in (
            {"snapshot_tag": "registry-v1", "packages": []},
            {"snapshot_tag": "registry-v1", "packages": [{"slug": "../evil"}]},
            {"snapshot_tag": "registry-v1", "packages": [], "extra": True},
        ):
            with self.assertRaises(ValueError):
                combine_plans([base, bad])
        with self.assertRaises(ValueError):
            combine_plans([])

    def test_combine_cli_writes_plan_atomically(self) -> None:
        with tempfile.TemporaryDirectory(prefix="vpshub-combine-cli-") as name:
            base = Path(name)
            base_plan = base / "base.json"
            upstream_plan = base / "upstream.json"
            output = base / "combined.json"
            base_plan.write_text(
                json.dumps({"snapshot_tag": "registry-v1", "packages": [{"slug": "vpshub"}]}) + "\n",
                encoding="utf-8",
            )
            upstream_plan.write_text(
                json.dumps(
                    {
                        "snapshot_tag": "registry-v1",
                        "packages": [{"slug": "xray"}, {"slug": "caddy"}],
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            status = combine_main(
                ["--base", str(base_plan), "--extra", str(upstream_plan), "--out", str(output)]
            )
            self.assertEqual(status, 0)
            combined = json.loads(output.read_text(encoding="utf-8"))
            self.assertEqual(
                [package["slug"] for package in combined["packages"]],
                ["vpshub", "xray", "caddy"],
            )
            self.assertTrue(output.read_bytes().endswith(b"\n"))
            self.assertEqual(list(base.glob("*.tmp-*")), [])


if __name__ == "__main__":
    unittest.main()
