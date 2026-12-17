from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
for candidate in (ROOT, HERE):
    if str(candidate) not in sys.path:
        sys.path.insert(0, str(candidate))

from scripts.collect_upstream import collect_release_assets  # noqa: E402
from scripts.combine_plans import combine_plans, write_plan  # noqa: E402
from scripts.finalize_manifest import build_manifest, write_manifest  # noqa: E402
from scripts.make_checksums import write_checksums  # noqa: E402
from scripts.plan_panel import build_panel_plan  # noqa: E402
from scripts.publish_alwaysdata import load_release  # noqa: E402
from m4_fixtures import CADDY_TAG, XRAY_TAG, make_fake_upstream  # noqa: E402

PANEL_VERSION = "0.4.0-m4.99"
STAMP = "2026-12-17T05:00:00Z"


class M4OfflinePipelineTests(unittest.TestCase):
    """Exercise the M4 release product with real project CLIs and ephemeral test keys."""

    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(prefix="vpshub-m4-pipeline-")
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.dist = self.base / "dist"
        self.work = self.base / ".work"
        self.dist.mkdir()
        self.work.mkdir()
        self.node = shutil.which("node")
        if self.node is None:
            self.skipTest("node is required for the cross-language M4 pipeline test")
        self.fake = make_fake_upstream()
        self._build_release_directory()

    def _run(self, args: list[str], *, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            args,
            cwd=ROOT,
            env=env,
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )

    def _build_release_directory(self) -> None:
        # M3 panel/installer/nohup bootstrap files plus M4 collected upstream assets.
        for arch in ("amd64", "arm64"):
            (self.dist / f"vpshub-{PANEL_VERSION}-linux-{arch}").write_bytes(
                f"fake-panel-{arch}-bytes".encode()
            )
            (self.dist / f"vpshub-installer-{PANEL_VERSION}-linux-{arch}").write_bytes(
                f"fake-installer-{arch}-bytes".encode()
            )
        bootstrap = b"#!/usr/bin/env bash\necho fake-offline-bootstrap\n"
        (self.dist / "install.sh").write_bytes(bootstrap)
        panel_plan = build_panel_plan(self.dist, PANEL_VERSION, "registry-v1", with_installer=True)
        write_plan(panel_plan, self.work / "base-plan.json")

        collect_release_assets(
            self.dist,
            self.work / "upstream-plan.json",
            report_path=self.work / "upstream-report.json",
            fetch=self.fake.fetch,
            token=None,
            sleep=self.fake.sleep,
            logger=lambda _message: None,
            timeout=5.0,
            attempts=3,
            backoff=0.1,
        )
        upstream_plan = json.loads((self.work / "upstream-plan.json").read_text(encoding="utf-8"))
        combined = combine_plans([panel_plan, upstream_plan])
        write_plan(combined, self.work / "release-plan.json")
        self.assertEqual(
            [p["slug"] for p in combined["packages"]],
            ["vpshub", "vpshub-installer", "xray", "caddy"],
        )

        manifest = build_manifest(
            self.dist, combined, sequence=1234, issued_at=STAMP
        )
        write_manifest(manifest, self.dist / "deps-manifest.json")
        self.manifest = manifest

        # Ephemeral Ed25519 material generated only for this test; never a real key.
        key_script = (
            'const {generateKeyPairSync}=require("node:crypto");'
            'const {publicKey,privateKey}=generateKeyPairSync("ed25519");'
            'process.stdout.write(JSON.stringify({'
            'publicKey:publicKey.export({type:"spki",format:"pem"}),'
            'secret:Buffer.from(privateKey.export({type:"pkcs8",format:"pem"}),"utf8").toString("base64")'
            "}));"
        )
        keygen = self._run([self.node, "-e", key_script])
        self.assertEqual(keygen.returncode, 0, keygen.stderr)
        material = json.loads(keygen.stdout)
        self.public_path = self.base / "test-public.pem"
        self.public_path.write_text(material["publicKey"], encoding="utf-8")
        self.sign_env = {**os.environ, "REGISTRY_SIGNING_KEY": material["secret"]}
        self.fake_secret = material["secret"]
        sign = self._run(
            [
                self.node,
                str(ROOT / "scripts" / "sign_manifest.mjs"),
                str(self.dist / "deps-manifest.json"),
                str(self.dist / "deps-manifest.sig"),
                "--public-key",
                str(self.public_path),
            ],
            env=self.sign_env,
        )
        self.assertEqual(sign.returncode, 0, sign.stderr)
        self.assertNotIn(self.fake_secret, sign.stdout + sign.stderr)
        write_checksums(self.dist)

    def _verify_cli(self) -> subprocess.CompletedProcess[str]:
        return self._run(
            [
                self.node,
                str(ROOT / "scripts" / "verify_release.mjs"),
                "--dir",
                str(self.dist),
                "--public-key",
                str(self.public_path),
            ]
        )

    def test_four_package_manifest_hashes_sizes_checksums_and_publisher_inventory(self) -> None:
        manifest = self.manifest
        self.assertEqual(manifest["schema_version"], 1)
        self.assertEqual(manifest["sequence"], 1234)
        self.assertEqual([p["slug"] for p in manifest["packages"]], ["vpshub", "vpshub-installer", "xray", "caddy"])
        self.assertEqual(
            {p["slug"]: len(p["assets"]) for p in manifest["packages"]},
            {"vpshub": 3, "vpshub-installer": 2, "xray": 2, "caddy": 2},
        )
        assets = [asset for package in manifest["packages"] for asset in package["assets"].values()]
        self.assertEqual(len(assets), 9)
        self.assertEqual(len({asset["filename"] for asset in assets}), 9)
        for asset in assets:
            data = (self.dist / asset["filename"]).read_bytes()
            self.assertEqual(asset["sha256"], hashlib.sha256(data).hexdigest())
            self.assertEqual(asset["size"], len(data))
            self.assertGreater(asset["size"], 0)

        panel, installer, xray, caddy = manifest["packages"]
        self.assertEqual(panel["version"], PANEL_VERSION)
        self.assertEqual(panel["policy"], "semver")
        self.assertIs(panel["upgrade"], True)
        self.assertEqual(set(panel["assets"]), {"amd64", "arm64", "noarch"})
        self.assertEqual(panel["assets"]["noarch"]["filename"], "install.sh")
        self.assertEqual(installer["version"], panel["version"])
        self.assertEqual(installer["policy"], "pinned")
        self.assertIs(installer["upgrade"], False)
        self.assertEqual(set(installer["assets"]), {"amd64", "arm64"})

        self.assertEqual(xray["repo"], "XTLS/Xray-core")
        self.assertEqual(xray["version"], XRAY_TAG)
        self.assertEqual(xray["policy"], "latest")
        self.assertIs(xray["upgrade"], True)
        self.assertEqual(set(xray["assets"]), {"amd64", "arm64"})
        self.assertEqual(xray["assets"]["amd64"]["filename"], f"xray-{XRAY_TAG}-linux-amd64.zip")
        self.assertEqual(xray["assets"]["arm64"]["filename"], f"xray-{XRAY_TAG}-linux-arm64.zip")
        self.assertEqual(caddy["repo"], "caddyserver/caddy")
        self.assertEqual(caddy["version"], CADDY_TAG)
        self.assertEqual(caddy["policy"], "latest")
        self.assertIs(caddy["upgrade"], False)
        self.assertEqual(set(caddy["assets"]), {"amd64", "arm64"})
        self.assertEqual(caddy["assets"]["amd64"]["filename"], f"caddy-{CADDY_TAG}-linux-amd64.tar.gz")
        self.assertEqual(caddy["assets"]["arm64"]["filename"], f"caddy-{CADDY_TAG}-linux-arm64.tar.gz")

        # SHA256SUMS covers exactly all 9 assets + manifest + signature (11 entries).
        lines = (self.dist / "SHA256SUMS").read_text(encoding="ascii").splitlines()
        expected_names = sorted(
            [asset["filename"] for asset in assets] + ["deps-manifest.json", "deps-manifest.sig"]
        )
        self.assertEqual(len(lines), 11)
        parsed = {}
        for line in lines:
            digest, filename = line.split("  ", 1)
            self.assertNotIn(filename, parsed)
            parsed[filename] = digest
            self.assertEqual(digest, hashlib.sha256((self.dist / filename).read_bytes()).hexdigest())
        self.assertEqual(sorted(parsed), expected_names)
        self.assertNotIn("SHA256SUMS", parsed)

        # The mandatory Alwaysdata publisher loads exactly this inventory offline.
        bundle = load_release(self.dist)
        self.assertEqual(set(bundle.asset_names), {asset["filename"] for asset in assets})
        self.assertEqual(len(bundle.asset_names), 9)
        self.assertEqual(len(bundle.files), 12)  # 9 assets + manifest + signature + SHA256SUMS
        self.assertEqual(bundle.upload_order[-3:], ("deps-manifest.sig", "deps-manifest.json", "SHA256SUMS"))

    def test_real_signing_and_verifier_accept_four_packages_and_reject_tampering(self) -> None:
        verify_manifest = self._run(
            [
                self.node,
                str(ROOT / "scripts" / "verify_manifest.mjs"),
                str(self.dist / "deps-manifest.json"),
                str(self.dist / "deps-manifest.sig"),
                "--public-key",
                str(self.public_path),
            ]
        )
        self.assertEqual(verify_manifest.returncode, 0, verify_manifest.stderr)
        self.assertRegex(verify_manifest.stdout, r"Ed25519 signature OK")

        ok = self._verify_cli()
        self.assertEqual(ok.returncode, 0, ok.stderr)
        self.assertRegex(ok.stdout, r"vpshub 0\.4\.0-m4\.99: 4 package\(s\), 9 asset\(s\) match SHA-256 and size")
        self.assertIn(f"xray {XRAY_TAG}, caddy {CADDY_TAG}", ok.stdout)

        # Same-size byte flip in an Xray archive.
        xray_path = self.dist / f"xray-{XRAY_TAG}-linux-arm64.zip"
        original = xray_path.read_bytes()
        tampered = bytes([original[0] ^ 0x01]) + original[1:]
        xray_path.write_bytes(tampered)
        failed = self._verify_cli()
        self.assertNotEqual(failed.returncode, 0)
        self.assertIn("SHA-256 mismatch", failed.stderr + failed.stdout)
        xray_path.write_bytes(original)
        self.assertEqual(self._verify_cli().returncode, 0)

        # Size change in a Caddy archive.
        caddy_path = self.dist / f"caddy-{CADDY_TAG}-linux-amd64.tar.gz"
        original = caddy_path.read_bytes()
        caddy_path.write_bytes(original + b"\x00")
        failed = self._verify_cli()
        self.assertNotEqual(failed.returncode, 0)
        self.assertIn("size mismatch", failed.stderr + failed.stdout)
        caddy_path.write_bytes(original)
        self.assertEqual(self._verify_cli().returncode, 0)

        # Byte change after signing invalidates the raw-manifest signature first.
        manifest_path = self.dist / "deps-manifest.json"
        original_manifest = manifest_path.read_bytes()
        manifest_path.write_bytes(original_manifest + b"\n")
        failed = self._verify_cli()
        self.assertNotEqual(failed.returncode, 0)
        self.assertIn("signature", (failed.stderr + failed.stdout).lower())
        manifest_path.write_bytes(original_manifest)
        self.assertEqual(self._verify_cli().returncode, 0)


if __name__ == "__main__":
    unittest.main()
