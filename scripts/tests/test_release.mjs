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

async function makeFixture(t, { upgrade = true, withInstaller = true, withBootstrap = true } = {}) {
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
      sha256: createHash("sha256").update(asset.bytes).digest("hex"),
      size: asset.bytes.length,
    };
  }
  if (withBootstrap) {
    manifestAssets.noarch = {
      filename: bootstrap.filename,
      sha256: createHash("sha256").update(bootstrap.bytes).digest("hex"),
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
  const manifest = {
    schema_version: 1,
    snapshot_tag: "registry-v1",
    sequence: 42,
    issued_at: "2026-12-17T05:00:00Z",
    synced_at: "2026-12-17T05:00:00Z",
    packages: [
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
      ...(withInstaller
        ? [
            {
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
                    sha256: createHash("sha256").update(asset.bytes).digest("hex"),
                    size: asset.bytes.length,
                  },
                ]),
              ),
            },
          ]
        : []),
    ],
  };
  const manifestBytes = Buffer.from(`${JSON.stringify(manifest, null, 2)}\n`);
  const signatureBytes = Buffer.from(encodeSignatureFile(signBytes(manifestBytes, privateKey)));
  fs.writeFileSync(path.join(dir, "deps-manifest.json"), manifestBytes);
  fs.writeFileSync(path.join(dir, "deps-manifest.sig"), signatureBytes);
  return {
    dir, publicKey, privateKey, publicPath, version, assets, bootstrap, installerAssets,
    manifest, manifestBytes, signatureBytes,
  };
}

test("verifyDirectory checks the signed raw manifest, bootstrap and all installer assets", async (t) => {
  const fixture = await makeFixture(t);
  const summary = await verifyDirectory(fixture.dir, fixture.publicPath);
  assert.equal(summary.panelVersion, fixture.version);
  assert.equal(summary.packageCount, 2);
  assert.deepEqual(summary.assets.map((a) => a.filename), [
    fixture.assets.amd64.filename,
    fixture.assets.arm64.filename,
    fixture.bootstrap.filename,
    fixture.installerAssets.amd64.filename,
    fixture.installerAssets.arm64.filename,
  ]);
});

test("verifyDirectory rejects changed asset, changed manifest bytes, and disallowed upgrade policy", async (t) => {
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

test("verifyBaseURL downloads from loopback HTTP and verifies signature before trusting manifest", async (t) => {
  const fixture = await makeFixture(t);
  const store = {
    "deps-manifest.json": fixture.manifestBytes,
    "deps-manifest.sig": fixture.signatureBytes,
    [fixture.assets.amd64.filename]: fixture.assets.amd64.bytes,
    [fixture.assets.arm64.filename]: fixture.assets.arm64.bytes,
    [fixture.bootstrap.filename]: fixture.bootstrap.bytes,
    [fixture.installerAssets.amd64.filename]: fixture.installerAssets.amd64.bytes,
    [fixture.installerAssets.arm64.filename]: fixture.installerAssets.arm64.bytes,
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
  assert.deepEqual(requests, [
    "deps-manifest.json",
    "deps-manifest.sig",
    fixture.assets.amd64.filename,
    fixture.assets.arm64.filename,
    fixture.bootstrap.filename,
    fixture.installerAssets.amd64.filename,
    fixture.installerAssets.arm64.filename,
  ]);

  // Same length, one changed byte: must fail the asset hash check.
  store[fixture.assets.arm64.filename] = Buffer.concat([
    fixture.assets.arm64.bytes.subarray(0, -1),
    Buffer.from([fixture.assets.arm64.bytes.at(-1) ^ 1]),
  ]);
  await assert.rejects(verifyBaseURL(base, options), /SHA-256 mismatch/);

  // A bad signature is rejected before JSON parsing is attempted.
  store[fixture.assets.arm64.filename] = fixture.assets.arm64.bytes;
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
