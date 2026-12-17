from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.render_install_bootstrap import asset_values, render_bootstrap

VERSION = "0.3.0-m3.7"
XRAY_VERSION = "v26.11.9"
CADDY_VERSION = "v2.11.9"
STAMP = "2026-12-17T05:00:00Z"
TEMPLATE = (ROOT / "scripts" / "install_bootstrap.sh.in").read_text(encoding="utf-8")
PRIMARY = "https://primary.test/"
FALLBACK = "https://fallback.test/"
OPENSSL = shutil.which("openssl")
BASH = shutil.which("bash")


def _bash_path(path: Path) -> str:
    """Return a POSIX path usable by Git Bash when tests run on Windows."""
    text = path.as_posix()
    drive = re.match(r"^([A-Za-z]):/(.*)$", text)
    if os.name == "nt" and drive:
        return f"/{drive.group(1).lower()}/{drive.group(2)}"
    return text


def _run_openssl(args: list[str]) -> bytes:
    if not OPENSSL:
        raise RuntimeError("openssl is required for bootstrap tests")
    completed = subprocess.run([OPENSSL, *args], check=True, capture_output=True)
    return completed.stdout


class BootstrapTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        if not OPENSSL:
            raise unittest.SkipTest("openssl not found on PATH")
        if not BASH:
            raise unittest.SkipTest("bash not found on PATH")
        cls.keydir = tempfile.TemporaryDirectory(prefix="vpshub-bootstrap-key-")
        cls.addClassCleanup(cls.keydir.cleanup)
        keydir = Path(cls.keydir.name)
        cls.key_path = keydir / "test-signing-key.pem"
        cls.pub_path = keydir / "test-public-key.pem"
        _run_openssl(["genpkey", "-algorithm", "ED25519", "-out", str(cls.key_path)])
        _run_openssl(["pkey", "-in", str(cls.key_path), "-pubout", "-out", str(cls.pub_path)])
        cls.public_pem = cls.pub_path.read_text(encoding="utf-8")

    def make_case(self) -> tuple[Path, Path, dict[str, str]]:
        case = Path(tempfile.mkdtemp(prefix="vpshub-bootstrap-test-"))
        self.addCleanup(shutil.rmtree, case, True)
        (case / "tmp").mkdir()
        (case / "fakebin").mkdir()
        (case / "assets").mkdir()
        (case / "primary").mkdir()
        (case / "fallback").mkdir()

        fake_installer = (
            "#!/usr/bin/env bash\n"
            'printf \'%s\\n\' "$*" >> "${FAKE_INSTALLER_LOG}"\n'
            'exit "${FAKE_INSTALLER_EXIT:-0}"\n'
        )
        for arch in ("amd64", "arm64"):
            (case / "assets" / f"vpshub-installer-{VERSION}-linux-{arch}").write_text(
                fake_installer, encoding="utf-8", newline="\n"
            )
            (case / "assets" / f"vpshub-{VERSION}-linux-{arch}").write_bytes(
                f"verified panel payload {arch}\n".encode()
            )
            (case / "assets" / f"xray-{XRAY_VERSION}-linux-{arch}.zip").write_bytes(
                f"verified xray archive payload {arch}\n".encode()
            )
            (case / "assets" / f"caddy-{CADDY_VERSION}-linux-{arch}.tar.gz").write_bytes(
                f"verified caddy archive payload {arch}\n".encode()
            )
        values = asset_values(case / "assets", VERSION, XRAY_VERSION, CADDY_VERSION)
        bootstrap = render_bootstrap(
            TEMPLATE, self.public_pem, VERSION, values, primary_base=PRIMARY, fallback_base=FALLBACK
        )
        bootstrap_path = case / "bootstrap.sh"
        bootstrap_path.write_text(bootstrap, encoding="utf-8", newline="\n")
        bootstrap_path.chmod(0o755)

        curl_script = (
            "#!/usr/bin/env bash\n"
            "set -u\n"
            'OUT=""\nURL=""\n'
            "while (( $# > 0 )); do\n"
            "  case \"$1\" in\n"
            "    --output) OUT=\"$2\"; shift 2 ;;\n"
            "    -o) OUT=\"$2\"; shift 2 ;;\n"
            "    --) shift; URL=\"${1:-}\"; shift || true ;;\n"
            "    *) shift ;;\n"
            "  esac\n"
            "done\n"
            'printf \'%s\\n\' "${URL}" >> "${FAKE_CURL_LOG}"\n'
            "case \"${URL}\" in\n"
            '  https://primary.test/*) ROOT="${FAKE_PRIMARY_DIR}" ;;\n'
            '  https://fallback.test/*) ROOT="${FAKE_FALLBACK_DIR}" ;;\n'
            "  *) exit 22 ;;\n"
            "esac\n"
            'NAME="${URL##*/}"\n'
            'if [[ -f "${ROOT}/.fail-all" || -f "${ROOT}/.fail-${NAME}" || ! -f "${ROOT}/${NAME}" ]]; then\n'
            "  exit 28\n"
            "fi\n"
            'cp -- "${ROOT}/${NAME}" "${OUT}"\n'
        )
        curl_path = case / "fakebin" / "curl"
        curl_path.write_text(curl_script, encoding="utf-8", newline="\n")
        curl_path.chmod(0o755)
        id_path = case / "fakebin" / "id"
        id_path.write_text("#!/usr/bin/env bash\nprintf '0\\n'\n", encoding="utf-8", newline="\n")
        id_path.chmod(0o755)
        return case, bootstrap_path, values

    def manifest_bytes(self, values: dict[str, str], *, installer_sha: str | None = None, installer_size: int | None = None) -> bytes:
        def asset(file_key: str, sha_key: str, size_key: str) -> dict:
            return {
                "filename": values[file_key],
                "sha256": values[sha_key],
                "size": int(values[size_key]),
            }

        installer = asset("INSTALLER_AMD64_FILE", "INSTALLER_AMD64_SHA256", "INSTALLER_AMD64_SIZE")
        if installer_sha is not None:
            installer["sha256"] = installer_sha
        if installer_size is not None:
            installer["size"] = installer_size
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
                        "amd64": asset("PANEL_AMD64_FILE", "PANEL_AMD64_SHA256", "PANEL_AMD64_SIZE"),
                        "arm64": asset("PANEL_ARM64_FILE", "PANEL_ARM64_SHA256", "PANEL_ARM64_SIZE"),
                        "noarch": {
                            "filename": "install.sh",
                            "sha256": hashlib.sha256(b"bootstrap").hexdigest(),
                            "size": len(b"bootstrap"),
                        },
                    },
                },
                {
                    "slug": "vpshub-installer",
                    "display_name": "VPS Hub Installer",
                    "repo": "meijia115/2027vpshub",
                    "version": VERSION,
                    "policy": "pinned",
                    "upgrade": False,
                    "synced_at": STAMP,
                    "assets": {
                        "amd64": installer,
                        "arm64": asset("INSTALLER_ARM64_FILE", "INSTALLER_ARM64_SHA256", "INSTALLER_ARM64_SIZE"),
                    },
                },
                {
                    "slug": "xray",
                    "display_name": "Xray-core",
                    "repo": "XTLS/Xray-core",
                    "version": XRAY_VERSION,
                    "policy": "latest",
                    "upgrade": True,
                    "synced_at": STAMP,
                    "assets": {
                        "amd64": asset("XRAY_AMD64_FILE", "XRAY_AMD64_SHA256", "XRAY_AMD64_SIZE"),
                        "arm64": asset("XRAY_ARM64_FILE", "XRAY_ARM64_SHA256", "XRAY_ARM64_SIZE"),
                    },
                },
                {
                    "slug": "caddy",
                    "display_name": "Caddy Web Server",
                    "repo": "caddyserver/caddy",
                    "version": CADDY_VERSION,
                    "policy": "latest",
                    "upgrade": False,
                    "synced_at": STAMP,
                    "assets": {
                        "amd64": asset("CADDY_AMD64_FILE", "CADDY_AMD64_SHA256", "CADDY_AMD64_SIZE"),
                        "arm64": asset("CADDY_ARM64_FILE", "CADDY_ARM64_SHA256", "CADDY_ARM64_SIZE"),
                    },
                },
            ],
        }
        return (json.dumps(manifest, ensure_ascii=False, indent=2) + "\n").encode("utf-8")

    def sign(self, manifest: bytes) -> bytes:
        keydir = Path(self.keydir.name)
        manifest_path = keydir / "manifest-to-sign.json"
        sig_path = keydir / "manifest.sig.bin"
        manifest_path.write_bytes(manifest)
        _run_openssl(["pkeyutl", "-sign", "-inkey", str(self.key_path), "-rawin", "-in", str(manifest_path), "-out", str(sig_path)])
        return base64.b64encode(sig_path.read_bytes()) + b"\n"

    def populate_release(
        self,
        case: Path,
        values: dict[str, str],
        name: str,
        *,
        manifest: bytes | None = None,
        signature: bytes | None = None,
        asset_mutation: tuple[str, bytes] | None = None,
        omit_asset: str | None = None,
    ) -> None:
        release = case / name
        original_manifest = manifest if manifest is not None else self.manifest_bytes(values)
        (release / "deps-manifest.json").write_bytes(original_manifest)
        (release / "deps-manifest.sig").write_bytes(signature if signature is not None else self.sign(original_manifest))
        for filename in (value for key, value in values.items() if key.endswith("_FILE")):
            if filename == omit_asset:
                continue
            shutil.copy2(case / "assets" / filename, release / filename)
        if asset_mutation is not None:
            filename, content = asset_mutation
            (release / filename).write_bytes(content)

    def populate_both(self, case: Path, values: dict[str, str]) -> None:
        self.populate_release(case, values, "primary")
        self.populate_release(case, values, "fallback")

    def run_bootstrap(self, case: Path, bootstrap: Path, *args: str, input_text: str = "") -> subprocess.CompletedProcess[str]:
        env = os.environ.copy()
        env["PATH"] = str(case / "fakebin") + os.pathsep + env.get("PATH", "")
        env["TMPDIR"] = _bash_path(case / "tmp")
        env["FAKE_CURL_LOG"] = "curl.log"
        env["FAKE_PRIMARY_DIR"] = "primary"
        env["FAKE_FALLBACK_DIR"] = "fallback"
        env["FAKE_INSTALLER_LOG"] = "installer.log"
        env["FAKE_BIN"] = _bash_path(case / "fakebin")
        env.pop("FAKE_INSTALLER_EXIT", None)
        # Some Git-for-Windows shells prepend /usr/bin again. Start one clean
        # shell that puts the fake command directory first before running the
        # bootstrap, so the test never depends on the host's real curl/id.
        wrapper = 'export PATH="${FAKE_BIN}:${PATH}"; exec bash "$@"'
        completed = subprocess.run(
            [BASH, "--noprofile", "--norc", "-c", wrapper, "bootstrap-test", str(bootstrap), *args],
            cwd=case,
            input=input_text.encode("utf-8"),
            capture_output=True,
            env=env,
            timeout=40,
        )
        return subprocess.CompletedProcess(
            completed.args,
            completed.returncode,
            completed.stdout.decode("utf-8", "replace"),
            completed.stderr.decode("utf-8", "replace"),
        )

    @staticmethod
    def curl_log(case: Path) -> list[str]:
        path = case / "curl.log"
        return path.read_text(encoding="utf-8").splitlines() if path.exists() else []

    @staticmethod
    def installer_log(case: Path) -> str:
        path = case / "installer.log"
        return path.read_text(encoding="utf-8") if path.exists() else ""

    def test_primary_success_verifies_before_running_installer(self) -> None:
        case, bootstrap, values = self.make_case()
        self.populate_both(case, values)
        result = self.run_bootstrap(case, bootstrap)
        self.assertEqual(result.returncode, 0, result.stderr)
        log = self.curl_log(case)
        self.assertEqual(log, [
            PRIMARY + "deps-manifest.json",
            PRIMARY + "deps-manifest.sig",
            PRIMARY + values["INSTALLER_AMD64_FILE"],
            PRIMARY + values["PANEL_AMD64_FILE"],
            PRIMARY + values["XRAY_AMD64_FILE"],
            PRIMARY + values["CADDY_AMD64_FILE"],
        ])
        self.assertFalse(any("fallback.test" in url for url in log))
        installer_log = self.installer_log(case)
        self.assertIn("install --binary ", installer_log)
        self.assertIn("--binary-sha256 " + values["PANEL_AMD64_SHA256"], installer_log)
        self.assertIn("--version " + VERSION, installer_log)
        self.assertIn("--xray-archive ", installer_log)
        self.assertIn("--xray-filename " + values["XRAY_AMD64_FILE"], installer_log)
        self.assertIn("--xray-sha256 " + values["XRAY_AMD64_SHA256"], installer_log)
        self.assertIn("--xray-size " + values["XRAY_AMD64_SIZE"], installer_log)
        self.assertIn("--caddy-archive ", installer_log)
        self.assertIn("--caddy-filename " + values["CADDY_AMD64_FILE"], installer_log)
        self.assertIn("--caddy-sha256 " + values["CADDY_AMD64_SHA256"], installer_log)
        self.assertIn("--caddy-size " + values["CADDY_AMD64_SIZE"], installer_log)
        self.assertIn("公钥验签、清单声明、文件大小与 SHA-256 全部通过", result.stderr)
        self.assertEqual(list((case / "tmp").iterdir()), [], "bootstrap must remove its temporary downloads")

    def test_four_package_manifest_and_extra_signed_package_are_supported(self) -> None:
        case, bootstrap, values = self.make_case()
        manifest = json.loads(self.manifest_bytes(values))
        self.assertEqual([p["slug"] for p in manifest["packages"]], ["vpshub", "vpshub-installer", "xray", "caddy"])
        manifest["packages"].append(
            {
                "slug": "future-component",
                "display_name": "Future component",
                "repo": "example/future-component",
                "version": "v1.0.0",
                "policy": "latest",
                "upgrade": False,
                "synced_at": STAMP,
                "assets": {
                    "amd64": {"filename": "future-amd64.tar.gz", "sha256": "1" * 64, "size": 123},
                },
            }
        )
        raw = (json.dumps(manifest, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
        self.populate_release(case, values, "primary", manifest=raw)
        result = self.run_bootstrap(case, bootstrap)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            self.curl_log(case),
            [
                PRIMARY + "deps-manifest.json",
                PRIMARY + "deps-manifest.sig",
                PRIMARY + values["INSTALLER_AMD64_FILE"],
                PRIMARY + values["PANEL_AMD64_FILE"],
                PRIMARY + values["XRAY_AMD64_FILE"],
                PRIMARY + values["CADDY_AMD64_FILE"],
            ],
        )
        self.assertIn("--binary-sha256 " + values["PANEL_AMD64_SHA256"], self.installer_log(case))

    def test_primary_download_failure_requires_explicit_consent(self) -> None:
        for answer in ("n\n", "\n", "", "yes please\n"):
            with self.subTest(answer=answer):
                case, bootstrap, values = self.make_case()
                self.populate_both(case, values)
                (case / "primary" / ".fail-all").write_text("simulate primary outage")
                result = self.run_bootstrap(case, bootstrap, input_text=answer)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("主源（Alwaysdata）下载失败", result.stderr)
                self.assertIn("是否明确同意尝试 GitHub 兜底源", result.stderr)
                self.assertIn("不会静默切源", result.stderr)
                self.assertFalse(any("fallback.test" in url for url in self.curl_log(case)), self.curl_log(case))
                self.assertEqual(self.installer_log(case), "")

    def test_consent_allows_fallback_but_still_verifies_and_runs_only_after_checks(self) -> None:
        for answer in ("y\n", "YES\n", "是\n"):
            with self.subTest(answer=answer):
                case, bootstrap, values = self.make_case()
                self.populate_both(case, values)
                (case / "primary" / ".fail-all").write_text("simulate primary outage")
                result = self.run_bootstrap(case, bootstrap, input_text=answer)
                self.assertEqual(result.returncode, 0, result.stderr)
                log = self.curl_log(case)
                self.assertEqual(log[:3], [
                    PRIMARY + "deps-manifest.json",
                    FALLBACK + "deps-manifest.json",
                    FALLBACK + "deps-manifest.sig",
                ])
                self.assertEqual(log[3:], [
                    FALLBACK + values["INSTALLER_AMD64_FILE"],
                    FALLBACK + values["PANEL_AMD64_FILE"],
                    FALLBACK + values["XRAY_AMD64_FILE"],
                    FALLBACK + values["CADDY_AMD64_FILE"],
                ])
                self.assertIn("你已同意尝试 GitHub 兜底源", result.stderr)
                self.assertIn("仍会先验签并核对大小与 SHA-256", result.stderr)
                self.assertIn("--binary-sha256 " + values["PANEL_AMD64_SHA256"], self.installer_log(case))

    def test_primary_signature_failure_aborts_without_consent_or_fallback(self) -> None:
        scenarios = ("changed-manifest", "wrong-signature", "non-base64-signature")
        for scenario in scenarios:
            with self.subTest(scenario=scenario):
                case, bootstrap, values = self.make_case()
                self.populate_both(case, values)
                manifest = case / "primary" / "deps-manifest.json"
                if scenario == "changed-manifest":
                    manifest.write_bytes(manifest.read_bytes() + b" ")
                elif scenario == "wrong-signature":
                    (case / "primary" / "deps-manifest.sig").write_bytes(
                        base64.b64encode(bytes([7]) * 64) + b"\n"
                    )
                else:
                    (case / "primary" / "deps-manifest.sig").write_bytes(b"this is not base64!\n")
                result = self.run_bootstrap(case, bootstrap, input_text="y\n")
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("安全校验失败", result.stderr)
                self.assertNotIn("是否明确同意尝试 GitHub 兜底源", result.stderr)
                log = self.curl_log(case)
                self.assertFalse(any("fallback.test" in url for url in log), log)
                self.assertNotIn(values["INSTALLER_AMD64_FILE"], " ".join(log))
                self.assertEqual(self.installer_log(case), "")

    def test_asset_hash_size_and_signed_manifest_mismatch_are_rejected(self) -> None:
        cases = ("hash-flip", "size-append", "signed-manifest-declares-different-size")
        for scenario in cases:
            with self.subTest(scenario=scenario):
                case, bootstrap, values = self.make_case()
                installer_name = values["INSTALLER_AMD64_FILE"]
                original = (case / "assets" / installer_name).read_bytes()
                if scenario == "hash-flip":
                    changed = bytearray(original)
                    changed[-2] ^= 1
                    self.populate_release(case, values, "primary", asset_mutation=(installer_name, bytes(changed)))
                    self.populate_release(case, values, "fallback")
                elif scenario == "size-append":
                    self.populate_release(case, values, "primary", asset_mutation=(installer_name, original + b"extra"))
                    self.populate_release(case, values, "fallback")
                else:
                    bad_manifest = self.manifest_bytes(values, installer_size=int(values["INSTALLER_AMD64_SIZE"]) + 1)
                    self.populate_release(case, values, "primary", manifest=bad_manifest)
                    self.populate_release(case, values, "fallback")
                result = self.run_bootstrap(case, bootstrap, input_text="y\n")
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("安全校验失败", result.stderr)
                self.assertNotIn("是否明确同意尝试 GitHub 兜底源", result.stderr)
                self.assertFalse(any("fallback.test" in url for url in self.curl_log(case)))
                self.assertEqual(self.installer_log(case), "")

    def test_signed_manifest_with_wrong_asset_declaration_aborts_before_asset_download(self) -> None:
        case, bootstrap, values = self.make_case()
        bad_manifest = self.manifest_bytes(values, installer_size=int(values["INSTALLER_AMD64_SIZE"]) + 1)
        self.populate_release(case, values, "primary", manifest=bad_manifest)
        self.populate_release(case, values, "fallback")
        result = self.run_bootstrap(case, bootstrap, input_text="y\n")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("已验签清单未声明预期", result.stderr)
        self.assertEqual(self.curl_log(case), [PRIMARY + "deps-manifest.json", PRIMARY + "deps-manifest.sig"])
        self.assertEqual(self.installer_log(case), "")

    def test_runtime_archives_are_bound_to_the_signed_manifest_without_fallback(self) -> None:
        for slug, file_key in (("xray", "XRAY_AMD64_FILE"), ("caddy", "CADDY_AMD64_FILE")):
            with self.subTest(kind=slug + "-asset-tamper"):
                case, bootstrap, values = self.make_case()
                self.populate_both(case, values)
                target = case / "primary" / values[file_key]
                changed = bytearray(target.read_bytes())
                changed[0] ^= 0x01
                target.write_bytes(bytes(changed))
                result = self.run_bootstrap(case, bootstrap, input_text="y\n")
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("安全校验失败", result.stderr)
                self.assertIn(slug.capitalize() + " 归档", result.stderr)
                self.assertNotIn("是否明确同意尝试 GitHub 兜底源", result.stderr)
                self.assertFalse(any("fallback.test" in url for url in self.curl_log(case)))
                self.assertEqual(self.installer_log(case), "")
                self.assertEqual(list((case / "tmp").iterdir()), [])

        for slug in ("xray", "caddy"):
            with self.subTest(kind=slug + "-signed-declaration-mismatch"):
                case, bootstrap, values = self.make_case()
                manifest = json.loads(self.manifest_bytes(values))
                package = next(item for item in manifest["packages"] if item["slug"] == slug)
                package["assets"]["amd64"]["sha256"] = "0" * 64
                raw = (json.dumps(manifest, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
                self.populate_both(case, values)
                self.populate_release(case, values, "primary", manifest=raw)
                result = self.run_bootstrap(case, bootstrap, input_text="y\n")
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("已验签清单未声明预期", result.stderr)
                self.assertNotIn("是否明确同意尝试 GitHub 兜底源", result.stderr)
                self.assertEqual(self.curl_log(case), [PRIMARY + "deps-manifest.json", PRIMARY + "deps-manifest.sig"])
                self.assertEqual(self.installer_log(case), "")

    def test_fallback_after_consent_is_still_verified(self) -> None:
        scenarios = ("bad-asset", "bad-signature", "missing-panel")
        for scenario in scenarios:
            with self.subTest(scenario=scenario):
                case, bootstrap, values = self.make_case()
                (case / "primary" / ".fail-all").write_text("primary outage")
                if scenario == "bad-asset":
                    bad = b"tampered installer payload"
                    self.populate_release(case, values, "fallback", asset_mutation=(values["INSTALLER_AMD64_FILE"], bad))
                elif scenario == "bad-signature":
                    self.populate_release(case, values, "fallback", signature=base64.b64encode(bytes(64)) + b"\n")
                else:
                    self.populate_release(case, values, "fallback", omit_asset=values["PANEL_AMD64_FILE"])
                result = self.run_bootstrap(case, bootstrap, input_text="y\n")
                self.assertNotEqual(result.returncode, 0)
                self.assertTrue(any("fallback.test" in url for url in self.curl_log(case)))
                self.assertIn(("安全校验失败" if scenario != "missing-panel" else "都无法下载完整发布文件"), result.stderr)
                self.assertEqual(self.installer_log(case), "")

    def test_fallback_loader_flag_skips_primary_but_still_verifies(self) -> None:
        case, bootstrap, values = self.make_case()
        self.populate_both(case, values)
        result = self.run_bootstrap(case, bootstrap, "--fallback-consented")
        self.assertEqual(result.returncode, 0, result.stderr)
        log = self.curl_log(case)
        self.assertTrue(log)
        self.assertTrue(all("fallback.test" in url for url in log), log)
        self.assertIn("--version " + VERSION, self.installer_log(case))

        case2, bootstrap2, values2 = self.make_case()
        self.populate_release(case2, values2, "primary")
        self.populate_release(case2, values2, "fallback", manifest=self.manifest_bytes(values2, installer_size=1))
        result2 = self.run_bootstrap(case2, bootstrap2, "--fallback-consented")
        self.assertNotEqual(result2.returncode, 0)
        self.assertIn("安全校验失败", result2.stderr)
        self.assertFalse(any("primary.test" in url for url in self.curl_log(case2)))
        self.assertEqual(self.installer_log(case2), "")

    def test_unsupported_arch_root_and_args_fail_before_download(self) -> None:
        case, bootstrap, values = self.make_case()
        self.populate_both(case, values)
        result = self.run_bootstrap(case, bootstrap, "--unexpected")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("不支持的引导参数", result.stderr)
        self.assertEqual(self.curl_log(case), [])
        self.assertEqual(self.installer_log(case), "")

    def test_render_contract_rejects_missing_or_unsafe_values(self) -> None:
        case, _bootstrap_path, values = self.make_case()
        with self.assertRaisesRegex(ValueError, "semantic version"):
            render_bootstrap(TEMPLATE, self.public_pem, "../bad", values)
        with self.assertRaisesRegex(ValueError, "HTTPS"):
            render_bootstrap(TEMPLATE, self.public_pem, VERSION, values, primary_base="http://primary.test/")
        with self.assertRaisesRegex(ValueError, "missing bootstrap values"):
            render_bootstrap(TEMPLATE, self.public_pem, VERSION, {"VERSION": VERSION})
        with self.assertRaisesRegex(ValueError, "unknown placeholders"):
            render_bootstrap(TEMPLATE + "\n@@NOT_A_VALUE@@\n", self.public_pem, VERSION, values)
        with self.assertRaisesRegex(ValueError, "PEM public key"):
            render_bootstrap(TEMPLATE, "not a key", VERSION, values)
        missing = case / "assets" / values["PANEL_AMD64_FILE"]
        missing.unlink()
        with self.assertRaisesRegex(ValueError, "missing"):
            asset_values(case / "assets", VERSION, XRAY_VERSION, CADDY_VERSION)

    def test_readme_loader_consents_before_initial_bootstrap_fallback(self) -> None:
        case, _unused_bootstrap, _values = self.make_case()
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        marker = "```bash\nbash -c "
        start = readme.index(marker) + len("```bash\n")
        loader = readme[start : readme.index("\n```", start)]

        loader_curl = (
            "#!/usr/bin/env bash\n"
            "set -u\n"
            'OUT=""\nURL=""\n'
            "while (( $# > 0 )); do\n"
            "  case \"$1\" in\n"
            "    --output) OUT=\"$2\"; shift 2 ;;\n"
            "    -o) OUT=\"$2\"; shift 2 ;;\n"
            "    --) shift; URL=\"${1:-}\"; shift || true ;;\n"
            "    https://*) URL=\"$1\"; shift ;;\n"
            "    *) shift ;;\n"
            "  esac\n"
            "done\n"
            'printf \'%s\\n\' "${URL}" >> "${FAKE_CURL_LOG}"\n'
            "case \"${URL}\" in\n"
            '  https://guitu.alwaysdata.net/install.sh) ROOT="${FAKE_LOADER_PRIMARY_DIR}" ;;\n'
            '  https://github.com/meijia115/2027vpshub/releases/download/registry-v1/install.sh) ROOT="${FAKE_LOADER_FALLBACK_DIR}" ;;\n'
            "  *) exit 22 ;;\n"
            "esac\n"
            'if [[ -f "${ROOT}/.fail-all" || ! -f "${ROOT}/install.sh" ]]; then exit 28; fi\n'
            'cp -- "${ROOT}/install.sh" "${OUT}"\n'
        )
        (case / "fakebin" / "curl").write_text(loader_curl, encoding="utf-8", newline="\n")
        sudo = case / "fakebin" / "sudo"
        sudo.write_text(
            "#!/usr/bin/env bash\n"
            'printf \'%s\\n\' "$*" >> "${FAKE_SUDO_LOG}"\n'
            'exec "$@"\n',
            encoding="utf-8",
            newline="\n",
        )
        sudo.chmod(0o755)
        for name in ("loader-primary", "loader-fallback"):
            (case / name).mkdir()
        fake_bootstrap = (
            "#!/usr/bin/env bash\n"
            'printf \'%s\\n\' "$*" >> "${FAKE_BOOTSTRAP_LOG}"\n'
            "exit 0\n"
        )
        (case / "loader-primary" / "install.sh").write_text(fake_bootstrap, encoding="utf-8", newline="\n")
        (case / "loader-fallback" / "install.sh").write_text(fake_bootstrap, encoding="utf-8", newline="\n")

        def run_loader(answer: str) -> subprocess.CompletedProcess[str]:
            env = os.environ.copy()
            env["PATH"] = str(case / "fakebin") + os.pathsep + env.get("PATH", "")
            env["TMPDIR"] = _bash_path(case / "tmp")
            env["FAKE_BIN"] = _bash_path(case / "fakebin")
            env["README_LOADER"] = loader
            env["FAKE_CURL_LOG"] = "loader-curl.log"
            env["FAKE_SUDO_LOG"] = "loader-sudo.log"
            env["FAKE_BOOTSTRAP_LOG"] = "loader-bootstrap.log"
            env["FAKE_LOADER_PRIMARY_DIR"] = "loader-primary"
            env["FAKE_LOADER_FALLBACK_DIR"] = "loader-fallback"
            wrapper = 'export PATH="${FAKE_BIN}:${PATH}"; exec bash -c "$README_LOADER"'
            completed = subprocess.run(
                [BASH, "--noprofile", "--norc", "-c", wrapper],
                cwd=case,
                input=answer.encode("utf-8"),
                capture_output=True,
                env=env,
                timeout=30,
            )
            return subprocess.CompletedProcess(
                completed.args,
                completed.returncode,
                completed.stdout.decode("utf-8", "replace"),
                completed.stderr.decode("utf-8", "replace"),
            )

        result = run_loader("")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((case / "loader-curl.log").read_text(encoding="utf-8").splitlines(), [
            "https://guitu.alwaysdata.net/install.sh",
        ])
        bootstrap_log = case / "loader-bootstrap.log"
        self.assertTrue(bootstrap_log.exists())
        self.assertNotIn("--fallback-consented", bootstrap_log.read_text(encoding="utf-8"))

        for name in ("loader-curl.log", "loader-sudo.log", "loader-bootstrap.log"):
            (case / name).unlink(missing_ok=True)
        (case / "loader-primary" / ".fail-all").write_text("primary bootstrap unavailable")
        result = run_loader("n\n")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("是否明确同意改用 GitHub 兜底源", result.stderr)
        self.assertIn("你未同意切换", result.stderr)
        self.assertEqual((case / "loader-curl.log").read_text(encoding="utf-8").splitlines(), [
            "https://guitu.alwaysdata.net/install.sh",
        ])
        self.assertFalse(bootstrap_log.exists())

        for name in ("loader-curl.log", "loader-sudo.log"):
            (case / name).unlink(missing_ok=True)
        result = run_loader("y\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((case / "loader-curl.log").read_text(encoding="utf-8").splitlines(), [
            "https://guitu.alwaysdata.net/install.sh",
            "https://github.com/meijia115/2027vpshub/releases/download/registry-v1/install.sh",
        ])
        self.assertIn("--fallback-consented", bootstrap_log.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
