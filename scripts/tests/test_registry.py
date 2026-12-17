from __future__ import annotations

import base64
import copy
import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.finalize_manifest import ManifestError, build_manifest, write_manifest
from scripts.make_checksums import build_checksums, write_checksums
from scripts.plan_panel import build_panel_plan, write_plan

VERSION = "0.1.0-m1.7"
STAMP = "2026-12-17T05:00:00Z"


class RegistryManifestTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(prefix="vpshub-manifest-test-")
        self.addCleanup(self.temp.cleanup)
        self.dist = Path(self.temp.name) / "dist"
        self.dist.mkdir()
        self.amd64 = self.dist / f"vpshub-{VERSION}-linux-amd64"
        self.arm64 = self.dist / f"vpshub-{VERSION}-linux-arm64"
        self.amd64.write_bytes(b"amd64-panel-bytes")
        self.arm64.write_bytes(b"arm64-panel-bytes-longer")

    def panel_plan(self) -> dict:
        return build_panel_plan(self.dist, VERSION, "registry-v1")

    def test_panel_plan_and_manifest_have_v2_contract_fields(self) -> None:
        plan = self.panel_plan()
        manifest = build_manifest(self.dist, plan, sequence=77, issued_at=STAMP)
        self.assertEqual(
            list(manifest),
            ["schema_version", "snapshot_tag", "sequence", "issued_at", "synced_at", "packages"],
        )
        self.assertEqual(manifest["schema_version"], 1)
        self.assertEqual(manifest["snapshot_tag"], "registry-v1")
        self.assertEqual(manifest["sequence"], 77)
        self.assertEqual(manifest["issued_at"], STAMP)
        self.assertEqual(manifest["synced_at"], STAMP)
        self.assertEqual(len(manifest["packages"]), 1)
        pkg = manifest["packages"][0]
        self.assertEqual(
            list(pkg),
            ["slug", "display_name", "repo", "version", "policy", "upgrade", "synced_at", "assets"],
        )
        self.assertEqual(pkg["slug"], "vpshub")
        self.assertEqual(pkg["repo"], "meijia115/2027vpshub")
        self.assertEqual(pkg["version"], VERSION)
        self.assertEqual(pkg["policy"], "semver")
        self.assertIs(pkg["upgrade"], True)
        self.assertEqual(pkg["synced_at"], STAMP)
        for arch, path in (("amd64", self.amd64), ("arm64", self.arm64)):
            asset = pkg["assets"][arch]
            data = path.read_bytes()
            self.assertEqual(asset["filename"], path.name)
            self.assertEqual(asset["sha256"], hashlib.sha256(data).hexdigest())
            self.assertEqual(asset["size"], len(data))
        self.assertEqual(set(pkg["assets"]), {"amd64", "arm64"})

    def test_write_plan_and_manifest_are_utf8_terminated_and_leave_no_temp(self) -> None:
        plan_path = Path(self.temp.name) / ".work" / "plan.json"
        write_plan(self.panel_plan(), plan_path)
        manifest = build_manifest(self.dist, json.loads(plan_path.read_text("utf-8")), 1, STAMP)
        out = self.dist / "deps-manifest.json"
        write_manifest(manifest, out)
        raw = out.read_bytes()
        self.assertTrue(raw.endswith(b"\n"))
        self.assertEqual(json.loads(raw), manifest)
        self.assertEqual(list(self.dist.glob("*.tmp-*")), [])
        self.assertEqual(list(plan_path.parent.glob("*.tmp-*")), [])

    def test_generic_plan_accepts_multiple_packages_and_noarch_asset(self) -> None:
        noarch = self.dist / "xray-1.2.3-linux-noarch.zip"
        noarch.write_bytes(b"noarch")
        plan = self.panel_plan()
        plan["packages"].append(
            {
                "slug": "xray",
                "display_name": "Xray-core",
                "repo": "XTLS/Xray-core",
                "version": "v1.2.3",
                "policy": "pinned",
                "upgrade": True,
                "assets": {"noarch": {"filename": noarch.name}},
            }
        )
        manifest = build_manifest(self.dist, plan, 2, STAMP)
        self.assertEqual([p["slug"] for p in manifest["packages"]], ["vpshub", "xray"])
        self.assertEqual(manifest["packages"][1]["assets"]["noarch"]["size"], 6)
        self.assertEqual(manifest["packages"][1]["upgrade"], True)

    def test_plan_panel_requires_both_binaries_and_semver(self) -> None:
        self.arm64.unlink()
        with self.assertRaisesRegex(ValueError, "missing"):
            self.panel_plan()
        self.arm64.write_bytes(b"")
        with self.assertRaisesRegex(ValueError, "empty"):
            self.panel_plan()
        self.arm64.write_bytes(b"arm64")
        for version in ("1.2", "v1.2.3", "01.2.3", "1.2.3/../../evil", "1.2.3 beta"):
            with self.subTest(version=version):
                with self.assertRaisesRegex(ValueError, "semantic version"):
                    build_panel_plan(self.dist, version, "registry-v1")
        with self.assertRaisesRegex(ValueError, "snapshot tag"):
            build_panel_plan(self.dist, VERSION, "../registry")

    def _write_m3_assets(self) -> tuple[Path, dict[str, Path]]:
        bootstrap = self.dist / "install.sh"
        bootstrap.write_bytes(b"#!/usr/bin/env bash\necho verified bootstrap\n")
        installer_amd64 = self.dist / f"vpshub-installer-{VERSION}-linux-amd64"
        installer_arm64 = self.dist / f"vpshub-installer-{VERSION}-linux-arm64"
        installer_amd64.write_bytes(b"installer-amd64-bytes")
        installer_arm64.write_bytes(b"installer-arm64-bytes-longer")
        return bootstrap, {"amd64": installer_amd64, "arm64": installer_arm64}

    def test_m3_plan_includes_signed_bootstrap_and_installer_package(self) -> None:
        bootstrap, installers = self._write_m3_assets()
        plan = build_panel_plan(self.dist, VERSION, "registry-v1", with_installer=True)
        self.assertEqual([p["slug"] for p in plan["packages"]], ["vpshub", "vpshub-installer"])
        panel, installer = plan["packages"]
        self.assertEqual(set(panel["assets"]), {"amd64", "arm64", "noarch"})
        self.assertEqual(panel["assets"]["noarch"], {"filename": bootstrap.name})
        self.assertEqual(panel["policy"], "semver")
        self.assertIs(panel["upgrade"], True)
        self.assertEqual(installer["version"], VERSION)
        self.assertEqual(installer["policy"], "pinned")
        self.assertIs(installer["upgrade"], False)
        self.assertEqual(set(installer["assets"]), {"amd64", "arm64"})
        for arch, path in installers.items():
            self.assertEqual(installer["assets"][arch], {"filename": path.name})

        manifest = build_manifest(self.dist, plan, sequence=88, issued_at=STAMP)
        m_panel, m_installer = manifest["packages"]
        for package, key, path in (
            (m_panel, "noarch", bootstrap),
            (m_installer, "amd64", installers["amd64"]),
            (m_installer, "arm64", installers["arm64"]),
        ):
            data = path.read_bytes()
            asset = package["assets"][key]
            self.assertEqual(asset["filename"], path.name)
            self.assertEqual(asset["sha256"], hashlib.sha256(data).hexdigest())
            self.assertEqual(asset["size"], len(data))
        self.assertEqual(len(m_panel["assets"]) + len(m_installer["assets"]), 5)

    def test_m3_plan_requires_bootstrap_and_both_installer_binaries(self) -> None:
        bootstrap, installers = self._write_m3_assets()
        bootstrap.unlink()
        with self.assertRaisesRegex(ValueError, "missing"):
            build_panel_plan(self.dist, VERSION, "registry-v1", with_installer=True)
        bootstrap.write_bytes(b"#!/usr/bin/env bash\n")
        installers["arm64"].unlink()
        with self.assertRaisesRegex(ValueError, "missing"):
            build_panel_plan(self.dist, VERSION, "registry-v1", with_installer=True)
        installers["arm64"].write_bytes(b"")
        with self.assertRaisesRegex(ValueError, "empty"):
            build_panel_plan(self.dist, VERSION, "registry-v1", with_installer=True)

    def test_manifest_hashes_actual_bytes_and_rejects_recorded_digest_or_size_drift(self) -> None:
        plan = self.panel_plan()
        plan["packages"][0]["assets"]["amd64"]["sha256"] = "0" * 64
        with self.assertRaisesRegex(ManifestError, "changed after collection"):
            build_manifest(self.dist, plan, 1, STAMP)
        plan = self.panel_plan()
        plan["packages"][0]["assets"]["amd64"]["size"] = 1
        with self.assertRaisesRegex(ManifestError, "size changed"):
            build_manifest(self.dist, plan, 1, STAMP)
        plan = self.panel_plan()
        plan["packages"][0]["assets"]["amd64"]["sha256"] = "A" * 64
        with self.assertRaisesRegex(ManifestError, "changed after collection"):
            build_manifest(self.dist, plan, 1, STAMP)

    def test_dangerous_or_inconsistent_plans_are_rejected(self) -> None:
        mutations = []

        def add(name, mutate, pattern):
            plan = self.panel_plan()
            mutate(plan)
            mutations.append((name, plan, pattern))

        add("path traversal", lambda p: p["packages"][0]["assets"]["amd64"].update(filename="../escape"), "unsafe")
        add("absolute filename", lambda p: p["packages"][0]["assets"]["amd64"].update(filename="/etc/passwd"), "unsafe")
        add("reserved filename", lambda p: p["packages"][0]["assets"]["amd64"].update(filename="deps-manifest.json"), "reserved")
        add("duplicate slug", lambda p: p["packages"].append({**copy.deepcopy(p["packages"][0]), "assets": {"noarch": {"filename": self.arm64.name + ".other"}}}), "duplicate package slug")
        add("duplicate filename", lambda p: p["packages"].append({**copy.deepcopy(p["packages"][0]), "slug": "other"}), "duplicate asset filename")
        add("unknown arch", lambda p: p["packages"][0]["assets"].update(riscv={"filename": self.amd64.name + ".rv"}), "unsupported architecture")
        add("upgrade is string", lambda p: p["packages"][0].update(upgrade="true"), "boolean")
        add("wrong semver policy", lambda p: p["packages"][0].update(version="latest"), "semantic version")
        add("unknown policy", lambda p: p["packages"][0].update(policy="nightly"), "policy")
        add("unknown plan field", lambda p: p.update(extra=True), "exactly snapshot_tag")
        add("unknown package field", lambda p: p["packages"][0].update(extra=True), "documented plan fields")
        add("missing asset", lambda p: p["packages"][0]["assets"].update(arm64={"filename": "absent-arm64"}), "missing")

        for name, plan, pattern in mutations:
            with self.subTest(name=name):
                with self.assertRaisesRegex(ManifestError, pattern):
                    build_manifest(self.dist, plan, 1, STAMP)

    def test_manifest_rejects_bad_sequence_timestamp_and_empty_asset(self) -> None:
        plan = self.panel_plan()
        for sequence in (0, -1, True, "1"):
            with self.subTest(sequence=sequence):
                with self.assertRaisesRegex(ManifestError, "sequence"):
                    build_manifest(self.dist, plan, sequence, STAMP)  # type: ignore[arg-type]
        for bad_stamp in ("2026-12-17", "2026-13-40T25:61:61Z", "2026-12-17T05:00:00+08:00"):
            with self.subTest(stamp=bad_stamp):
                with self.assertRaisesRegex(ManifestError, "timestamp|issued_at"):
                    build_manifest(self.dist, plan, 1, bad_stamp)
        self.amd64.write_bytes(b"")
        with self.assertRaisesRegex(ManifestError, "empty"):
            build_manifest(self.dist, plan, 1, STAMP)

    def test_checksums_exactly_cover_assets_manifest_and_signature(self) -> None:
        manifest = build_manifest(self.dist, self.panel_plan(), 1, STAMP)
        write_manifest(manifest, self.dist / "deps-manifest.json")
        (self.dist / "deps-manifest.sig").write_text(
            base64.b64encode(bytes(range(64))).decode("ascii") + "\n", encoding="ascii"
        )
        (self.dist / "unrelated.tmp").write_bytes(b"must not be published")
        sums_path = write_checksums(self.dist)
        lines = sums_path.read_text(encoding="utf-8").splitlines()
        names = [line.split("  ", 1)[1] for line in lines]
        expected = sorted([self.amd64.name, self.arm64.name, "deps-manifest.json", "deps-manifest.sig"])
        self.assertEqual(names, expected)
        self.assertNotIn("SHA256SUMS", names)
        self.assertNotIn("unrelated.tmp", names)
        for line in lines:
            digest, filename = line.split("  ", 1)
            self.assertEqual(digest, hashlib.sha256((self.dist / filename).read_bytes()).hexdigest())
            self.assertRegex(digest, r"^[0-9a-f]{64}$")
        self.assertEqual(sums_path.read_bytes(), ("\n".join(lines) + "\n").encode("utf-8"))

    def test_checksum_generation_rejects_missing_signature_or_asset(self) -> None:
        write_manifest(build_manifest(self.dist, self.panel_plan(), 1, STAMP), self.dist / "deps-manifest.json")
        with self.assertRaisesRegex(ValueError, "deps-manifest.sig"):
            build_checksums(self.dist)
        (self.dist / "deps-manifest.sig").write_text(base64.b64encode(bytes(64)).decode() + "\n", encoding="ascii")
        self.assertEqual(len(build_checksums(self.dist)), 4)
        self.arm64.unlink()
        with self.assertRaisesRegex(ValueError, "missing"):
            build_checksums(self.dist)

    def test_checksum_generation_rejects_reserved_or_duplicate_manifest_assets(self) -> None:
        manifest = build_manifest(self.dist, self.panel_plan(), 1, STAMP)
        (self.dist / "deps-manifest.sig").write_text(base64.b64encode(bytes(64)).decode() + "\n", encoding="ascii")
        manifest["packages"][0]["assets"]["amd64"]["filename"] = "SHA256SUMS"
        (self.dist / "deps-manifest.json").write_bytes((json.dumps(manifest) + "\n").encode())
        with self.assertRaisesRegex(ValueError, "reserved"):
            build_checksums(self.dist)
        manifest["packages"][0]["assets"]["amd64"]["filename"] = manifest["packages"][0]["assets"]["arm64"]["filename"]
        (self.dist / "deps-manifest.json").write_bytes((json.dumps(manifest) + "\n").encode())
        with self.assertRaisesRegex(ValueError, "duplicate"):
            build_checksums(self.dist)


if __name__ == "__main__":
    unittest.main()
