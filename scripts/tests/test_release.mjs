import assert from "node:assert/strict";
import { createHash, generateKeyPairSync } from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import {
  encodeSignatureFile,
  publicKeyToPem,
  signBytes,
} from "../lib/ed25519.mjs";
import {
  validatePublicBaseURL,
  verifyBaseURL,
  verifyDirectory,
} from "../verify_release.mjs";

const XRAY_VERSION = "v1.26.11";
const CADDY_VERSION = "v2.11.9";

function sha256(bytes) {
  return createHash("sha256").update(bytes).digest("hex");
}

function cloneManifest(fixture) {
  return JSON.parse(JSON.stringify(fixture.manifest));
}

function writeSignedManifest(fixture, manifest) {
  const manifestBytes = Buffer.from(`${JSON.stringify(manifest, null, 2)}\n`);
  const signatureBytes = Buffer.from(
    encodeSignatureFile(signBytes(manifestBytes, fixture.privateKey)),
  );
  fs.writeFileSync(path.join(fixture.dir, "deps-manifest.json"), manifestBytes);
  fs.writeFileSync(path.join(fixture.dir, "deps-manifest.sig"), signatureBytes);
  return { manifest, manifestBytes, signatureBytes };
}

function packageOf(manifest, slug) {
  return manifest.packages.find((pkg) => pkg.slug === slug);
}

async function makeFixture(
  t,
  {
    upgrade = true,
    withInstaller = true,
    withBootstrap = true,
    withXray = true,
    withCaddy = true,
  } = {},
) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "vpshub-release-test-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const publicPath = path.join(dir, "test-public.pem");
  fs.writeFileSync(publicPath, publicKeyToPem(publicKey));
  const version = "0.1.0-m1.42";
  const assets = {
    amd64: {
      filename: `vpshub-${version}-linux-amd64`,
      bytes: Buffer.from("ELF-amd64-test-payload"),
    },
    arm64: {
      filename: `vpshub-${version}-linux-arm64`,
      bytes: Buffer.from("ELF-arm64-test-payload-with-other-length"),
    },
  };
  const bootstrap = { filename: "install.sh", bytes: Buffer.from("#!/usr/bin/env bash\necho test-bootstrap\n") };
  if (withBootstrap) {
    fs.writeFileSync(path.join(dir, bootstrap.filename), bootstrap.bytes);
  }
  const manifestAssets = {};
  for (const [arch, asset] of Object.entries(assets)) {
    fs.writeFileSync(path.join(dir, asset.filename), asset.bytes);
    manifestAssets[arch] = {
      filename: asset.filename,
      sha256: sha256(asset.bytes),
      size: asset.bytes.length,
    };
  }
  if (withBootstrap) {
    manifestAssets.noarch = {
      filename: bootstrap.filename,
      sha256: sha256(bootstrap.bytes),
      size: bootstrap.bytes.length,
    };
  }
  const installerAssets = {};
  for (const arch of ["amd64", "arm64"]) {
    const bytes = Buffer.from(`ELF-installer-${arch}-payload`);
    const filename = `vpshub-installer-${version}-linux-${arch}`;
    installerAssets[arch] = { filename, bytes };
    fs.writeFileSync(path.join(dir, filename), bytes);
  }
  const baseAssets = {
    xray: {
      amd64: { filename: `xray-${XRAY_VERSION}-linux-amd64.zip`, bytes: Buffer.from("zip-xray-amd64-payload") },
      arm64: { filename: `xray-${XRAY_VERSION}-linux-arm64.zip`, bytes: Buffer.from("zip-xray-arm64-other-length") },
    },
    caddy: {
      amd64: { filename: `caddy-${CADDY_VERSION}-linux-amd64.tar.gz`, bytes: Buffer.from("tgz-caddy-amd64-payload") },
      arm64: { filename: `caddy-${CADDY_VERSION}-linux-arm64.tar.gz`, bytes: Buffer.from("tgz-caddy-arm64-other-length") },
    },
  };
  const baseManifestAssets = {};
  for (const [slug, perArch] of Object.entries(baseAssets)) {
    baseManifestAssets[slug] = {};
    for (const [arch, asset] of Object.entries(perArch)) {
      fs.writeFileSync(path.join(dir, asset.filename), asset.bytes);
      baseManifestAssets[slug][arch] = {
        filename: asset.filename,
        sha256: sha256(asset.bytes),
        size: asset.bytes.length,
      };
    }
  }
  const packages = [
    {
      slug: "vpshub",
      display_name: "VPS Hub",
      repo: "meijia115/2027vpshub",
      version,
      policy: "semver",
      upgrade,
      synced_at: "2026-12-17T05:00:00Z",
      assets: manifestAssets,
    },
  ];
  if (withInstaller) {
    packages.push({
      slug: "vpshub-installer",
      display_name: "VPS Hub Installer",
      repo: "meijia115/2027vpshub",
      version,
      policy: "pinned",
      upgrade: false,
      synced_at: "2026-12-17T05:00:00Z",
      assets: Object.fromEntries(
        Object.entries(installerAssets).map(([arch, asset]) => [
          arch,
          {
            filename: asset.filename,
            sha256: sha256(asset.bytes),
            size: asset.bytes.length,
          },
        ]),
      ),
    });
  }
  if (withXray) {
    packages.push({
      slug: "xray",
      display_name: "Xray-core",
      repo: "XTLS/Xray-core",
      version: XRAY_VERSION,
      policy: "latest",
      upgrade: true,
      synced_at: "2026-12-17T05:00:00Z",
      assets: baseManifestAssets.xray,
    });
  }
  if (withCaddy) {
    packages.push({
      slug: "caddy",
      display_name: "Caddy Web Server",
      repo: "caddyserver/caddy",
      version: CADDY_VERSION,
      policy: "latest",
      upgrade: false,
      synced_at: "2026-12-17T05:00:00Z",
      assets: baseManifestAssets.caddy,
    });
  }
  const manifest = {
    schema_version: 1,
    snapshot_tag: "registry-v1",
    sequence: 42,
    issued_at: "2026-12-17T05:00:00Z",
    synced_at: "2026-12-17T05:00:00Z",
    packages,
  };
  const manifestBytes = Buffer.from(`${JSON.stringify(manifest, null, 2)}\n`);
  const signatureBytes = Buffer.from(encodeSignatureFile(signBytes(manifestBytes, privateKey)));
  fs.writeFileSync(path.join(dir, "deps-manifest.json"), manifestBytes);
  fs.writeFileSync(path.join(dir, "deps-manifest.sig"), signatureBytes);
  return {
    dir, publicKey, privateKey, publicPath, version, assets, bootstrap, installerAssets,
    baseAssets, xrayVersion: XRAY_VERSION, caddyVersion: CADDY_VERSION,
    manifest, manifestBytes, signatureBytes,
  };
}

test("verifyDirectory checks the signed raw manifest and all four packages' assets", async (t) => {
  const fixture = await makeFixture(t);
  const summary = await verifyDirectory(fixture.dir, fixture.publicPath);
  assert.equal(summary.panelVersion, fixture.version);
  assert.equal(summary.packageCount, 4);
  assert.deepEqual(summary.baseVersions, {
    xray: fixture.xrayVersion,
    caddy: fixture.caddyVersion,
  });
  assert.deepEqual(summary.assets.map((a) => a.filename), [
    fixture.assets.amd64.filename,
    fixture.assets.arm64.filename,
    fixture.bootstrap.filename,
    fixture.installerAssets.amd64.filename,
    fixture.installerAssets.arm64.filename,
    fixture.baseAssets.xray.amd64.filename,
    fixture.baseAssets.xray.arm64.filename,
    fixture.baseAssets.caddy.amd64.filename,
    fixture.baseAssets.caddy.arm64.filename,
  ]);
});

test("verifyDirectory rejects changed assets, changed manifest bytes, and panel policy violations", async (t) => {
  const assetTamper = await makeFixture(t);
  const changed = Buffer.from(assetTamper.assets.amd64.bytes);
  changed[0] ^= 0x01;
  fs.writeFileSync(path.join(assetTamper.dir, assetTamper.assets.amd64.filename), changed);
  await assert.rejects(verifyDirectory(assetTamper.dir, assetTamper.publicPath), /SHA-256 mismatch/);

  const manifestTamper = await makeFixture(t);
  fs.appendFileSync(path.join(manifestTamper.dir, "deps-manifest.json"), "\n");
  await assert.rejects(verifyDirectory(manifestTamper.dir, manifestTamper.publicPath), /signature/);

  const noUpgrade = await makeFixture(t, { upgrade: false });
  await assert.rejects(verifyDirectory(noUpgrade.dir, noUpgrade.publicPath), /upgrade: true/);

  const badSig = await makeFixture(t);
  fs.writeFileSync(path.join(badSig.dir, "deps-manifest.sig"), `${Buffer.alloc(64).toString("base64")}\n`);
  await assert.rejects(verifyDirectory(badSig.dir, badSig.publicPath), /signature/);

  const noInstaller = await makeFixture(t, { withInstaller: false });
  await assert.rejects(verifyDirectory(noInstaller.dir, noInstaller.publicPath), /vpshub-installer/);

  const noBootstrap = await makeFixture(t, { withBootstrap: false });
  await assert.rejects(verifyDirectory(noBootstrap.dir, noBootstrap.publicPath), /install\.sh/);
});

test("verifyDirectory requires both official base packages with exact version, architecture and upgrade rules", async (t) => {
  const missingXray = await makeFixture(t, { withXray: false });
  await assert.rejects(verifyDirectory(missingXray.dir, missingXray.publicPath), /missing the xray base package/);

  const missingCaddy = await makeFixture(t, { withCaddy: false });
  await assert.rejects(verifyDirectory(missingCaddy.dir, missingCaddy.publicPath), /missing the caddy base package/);

  const cases = [
    {
      name: "xray upgrade disabled",
      slug: "xray",
      pattern: /xray package must have upgrade: true/,
      mutate: (pkg) => { pkg.upgrade = false; },
    },
    {
      name: "caddy upgrade enabled",
      slug: "caddy",
      pattern: /caddy package must have upgrade: false/,
      mutate: (pkg) => { pkg.upgrade = true; },
    },
    {
      name: "xray not latest policy",
      slug: "xray",
      pattern: /xray package policy must be "latest"/,
      mutate: (pkg) => { pkg.policy = "pinned"; },
    },
    {
      name: "caddy not latest policy",
      slug: "caddy",
      pattern: /caddy package policy must be "latest"/,
      mutate: (pkg) => { pkg.policy = "semver"; },
    },
    {
      name: "caddy third-party repo",
      slug: "caddy",
      pattern: /official repo caddyserver\/caddy/,
      mutate: (pkg) => { pkg.repo = "evil/caddy-mirror"; },
    },
    {
      name: "xray non-version tag",
      slug: "xray",
      pattern: /stable upstream release tag/,
      mutate: (pkg) => { pkg.version = "latest"; },
    },
    {
      name: "caddy incomplete version",
      slug: "caddy",
      pattern: /stable upstream release tag/,
      mutate: (pkg) => { pkg.version = "v2.11"; },
    },
    {
      name: "xray filename does not match version",
      slug: "xray",
      pattern: /xray amd64 asset must be named xray-v1\.26\.11-linux-amd64\.zip/,
      mutate: (pkg) => { pkg.assets.amd64.filename = "Xray-linux-64.zip"; },
    },
    {
      name: "caddy wrong archive extension",
      slug: "caddy",
      pattern: /caddy arm64 asset must be named caddy-v2\.11\.9-linux-arm64\.tar\.gz/,
      mutate: (pkg) => { pkg.assets.arm64.filename = "caddy-v2.11.9-linux-arm64.zip"; },
    },
    {
      name: "xray missing arm64",
      slug: "xray",
      pattern: /exactly the amd64 and arm64 assets/,
      mutate: (pkg) => { delete pkg.assets.arm64; },
    },
    {
      name: "caddy missing amd64",
      slug: "caddy",
      pattern: /exactly the amd64 and arm64 assets/,
      mutate: (pkg) => { delete pkg.assets.amd64; },
    },
    {
      name: "xray extra noarch asset",
      slug: "xray",
      pattern: /exactly the amd64 and arm64 assets/,
      mutate: (pkg) => {
        pkg.assets.noarch = {
          filename: "xray-extra.zip",
          sha256: "0".repeat(64),
          size: 1,
        };
      },
    },
  ];
  for (const testCase of cases) {
    await t.test(testCase.name, async (st) => {
      const fixture = await makeFixture(st);
      const manifest = cloneManifest(fixture);
      testCase.mutate(packageOf(manifest, testCase.slug));
      writeSignedManifest(fixture, manifest);
      await assert.rejects(
        verifyDirectory(fixture.dir, fixture.publicPath),
        testCase.pattern,
      );
    });
  }
});

test("verifyDirectory rejects tampering any Xray or Caddy architecture (same size or changed size)", async (t) => {
  for (const slug of ["xray", "caddy"]) {
    for (const arch of ["amd64", "arm64"]) {
      await t.test(`${slug} ${arch} same-size byte flip`, async (st) => {
        const fixture = await makeFixture(st);
        const asset = fixture.baseAssets[slug][arch];
        const changed = Buffer.from(asset.bytes);
        changed[0] ^= 0x01;
        fs.writeFileSync(path.join(fixture.dir, asset.filename), changed);
        await assert.rejects(
          verifyDirectory(fixture.dir, fixture.publicPath),
          /SHA-256 mismatch/,
        );
      });
      await t.test(`${slug} ${arch} appended byte`, async (st) => {
        const fixture = await makeFixture(st);
        const asset = fixture.baseAssets[slug][arch];
        fs.appendFileSync(path.join(fixture.dir, asset.filename), Buffer.from([0]));
        await assert.rejects(
          verifyDirectory(fixture.dir, fixture.publicPath),
          /size mismatch/,
        );
      });
    }
  }
});

test("verifyBaseURL downloads all four packages and rejects changed Xray or Caddy assets", async (t) => {
  const fixture = await makeFixture(t);
  const store = {
    "deps-manifest.json": fixture.manifestBytes,
    "deps-manifest.sig": fixture.signatureBytes,
    [fixture.assets.amd64.filename]: fixture.assets.amd64.bytes,
    [fixture.assets.arm64.filename]: fixture.assets.arm64.bytes,
    [fixture.bootstrap.filename]: fixture.bootstrap.bytes,
    [fixture.installerAssets.amd64.filename]: fixture.installerAssets.amd64.bytes,
    [fixture.installerAssets.arm64.filename]: fixture.installerAssets.arm64.bytes,
    [fixture.baseAssets.xray.amd64.filename]: fixture.baseAssets.xray.amd64.bytes,
    [fixture.baseAssets.xray.arm64.filename]: fixture.baseAssets.xray.arm64.bytes,
    [fixture.baseAssets.caddy.amd64.filename]: fixture.baseAssets.caddy.amd64.bytes,
    [fixture.baseAssets.caddy.arm64.filename]: fixture.baseAssets.caddy.arm64.bytes,
  };
  const requests = [];
  const server = http.createServer((req, res) => {
    const pathname = new URL(req.url, "http://localhost").pathname.slice(1);
    requests.push(pathname);
    const data = store[pathname];
    if (!data) {
      res.writeHead(404).end("missing");
      return;
    }
    res.writeHead(200, { "Content-Type": "application/octet-stream", "Content-Length": String(data.length) });
    res.end(data);
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  t.after(() => new Promise((resolve) => server.close(resolve)));
  const base = `http://127.0.0.1:${server.address().port}`;
  const options = { publicKeyPath: fixture.publicPath, fetchAttempts: 1, fetchDelayMs: 0 };
  const summary = await verifyBaseURL(base, options);
  assert.equal(summary.panelVersion, fixture.version);
  assert.equal(summary.packageCount, 4);
  assert.deepEqual(summary.baseVersions, {
    xray: fixture.xrayVersion,
    caddy: fixture.caddyVersion,
  });
  assert.deepEqual(requests, [
    "deps-manifest.json",
    "deps-manifest.sig",
    fixture.assets.amd64.filename,
    fixture.assets.arm64.filename,
    fixture.bootstrap.filename,
    fixture.installerAssets.amd64.filename,
    fixture.installerAssets.arm64.filename,
    fixture.baseAssets.xray.amd64.filename,
    fixture.baseAssets.xray.arm64.filename,
    fixture.baseAssets.caddy.amd64.filename,
    fixture.baseAssets.caddy.arm64.filename,
  ]);

  // Same length, one changed byte in an Xray archive: must fail the asset hash check.
  const originalXrayArm64 = store[fixture.baseAssets.xray.arm64.filename];
  store[fixture.baseAssets.xray.arm64.filename] = Buffer.concat([
    originalXrayArm64.subarray(0, -1),
    Buffer.from([originalXrayArm64.at(-1) ^ 1]),
  ]);
  await assert.rejects(verifyBaseURL(base, options), /SHA-256 mismatch/);

  // Changed size in a Caddy archive: must fail the signed size check.
  store[fixture.baseAssets.xray.arm64.filename] = originalXrayArm64;
  store[fixture.baseAssets.caddy.amd64.filename] = Buffer.concat([
    fixture.baseAssets.caddy.amd64.bytes,
    Buffer.from([0]),
  ]);
  await assert.rejects(verifyBaseURL(base, options), /size mismatch/);

  // A bad signature is rejected before JSON parsing is attempted.
  store[fixture.baseAssets.caddy.amd64.filename] = fixture.baseAssets.caddy.amd64.bytes;
  store["deps-manifest.json"] = Buffer.from("not-json");
  store["deps-manifest.sig"] = Buffer.from(encodeSignatureFile(Buffer.alloc(64)));
  await assert.rejects(verifyBaseURL(base, options), /signature/);
});

test("public source URL rules require HTTPS except loopback test servers", () => {
  assert.equal(validatePublicBaseURL("https://guitu.alwaysdata.net/"), "https://guitu.alwaysdata.net");
  assert.equal(validatePublicBaseURL("http://127.0.0.1:8080/"), "http://127.0.0.1:8080");
  assert.equal(validatePublicBaseURL("http://localhost:3000"), "http://localhost:3000");
  for (const bad of [
    "http://guitu.alwaysdata.net",
    "ftp://guitu.alwaysdata.net",
    "https://user:pass@guitu.alwaysdata.net",
    "https://guitu.alwaysdata.net/?x=1",
    "not a url",
  ]) {
    assert.throws(() => validatePublicBaseURL(bad));
  }
});
