import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createPublicKey, generateKeyPairSync } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import {
  CANONICAL_PUBLIC_KEY_PATH,
  assertKeyMatchesPublicKey,
  decodeBase64Strict,
  decodeSignatureFile,
  encodeSignatureFile,
  loadPrivateKeyFromSecret,
  loadPublicKey,
  publicKeyToPem,
  readPublicKeyFile,
  signBytes,
  shortPublicKeyFingerprint,
  verifyBytes,
} from "../lib/ed25519.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const SCRIPTS = path.resolve(HERE, "..");

function ephemeralMaterial() {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const privatePem = privateKey.export({ type: "pkcs8", format: "pem" });
  return {
    publicKey,
    privateKey,
    publicPem: publicKeyToPem(publicKey),
    secret: Buffer.from(privatePem, "utf8").toString("base64"),
  };
}

test("Ed25519 exact-byte signing accepts valid input and rejects tampering", () => {
  const material = ephemeralMaterial();
  const manifest = Buffer.from('{"schema_version":1}\n', "utf8");
  const signature = signBytes(manifest, material.privateKey);
  const parsed = decodeSignatureFile(Buffer.from(encodeSignatureFile(signature)));
  assert.equal(verifyBytes(manifest, parsed, material.publicKey), true);
  assert.equal(verifyBytes(Buffer.concat([manifest, Buffer.from(" ")]), parsed, material.publicKey), false);
  const changed = Buffer.from(parsed);
  changed[0] ^= 0x80;
  assert.equal(verifyBytes(manifest, changed, material.publicKey), false);
  const other = ephemeralMaterial();
  assert.equal(verifyBytes(manifest, parsed, other.publicKey), false);
});

test("secret format is strictly one-line base64 of PKCS#8 Ed25519 PEM", () => {
  const material = ephemeralMaterial();
  const loaded = loadPrivateKeyFromSecret(material.secret);
  assert.equal(loaded.asymmetricKeyType, "ed25519");
  assert.equal(
    createPublicKey(loaded).export({ type: "spki", format: "der" }).toString("hex"),
    material.publicKey.export({ type: "spki", format: "der" }).toString("hex"),
  );
  assert.doesNotThrow(() => assertKeyMatchesPublicKey(loaded, material.publicPem));
  assert.throws(
    () => assertKeyMatchesPublicKey(loaded, otherPem()),
    /does not match keys\/registry_ed25519_public\.pem/,
  );

  for (const bad of [
    "",
    "not base64!",
    `${material.secret}\n${material.secret}`,
    material.secret.replace(/=+$/u, ""),
    "-----BEGIN PRIVATE KEY-----\nraw\n-----END PRIVATE KEY-----\n",
  ]) {
    assert.throws(() => loadPrivateKeyFromSecret(bad), (error) => {
      assert.equal(error.message.includes(material.secret), false);
      return true;
    });
  }

  const rsa = generateKeyPairSync("rsa", { modulusLength: 2048 }).privateKey;
  const rsaSecret = Buffer.from(rsa.export({ type: "pkcs8", format: "pem" })).toString("base64");
  assert.throws(() => loadPrivateKeyFromSecret(rsaSecret), /not an Ed25519/);
  assert.throws(() => decodeBase64Strict("AA=A", "test"), /not canonical base64/);
});

function otherPem() {
  return publicKeyToPem(ephemeralMaterial().publicKey);
}

test("signature file format rejects trailing junk and multiline input", () => {
  const material = ephemeralMaterial();
  const encoded = encodeSignatureFile(signBytes(Buffer.from("m"), material.privateKey));
  assert.doesNotThrow(() => decodeSignatureFile(Buffer.from(encoded)));
  for (const bad of [
    "",
    "\n",
    "not-base64\n",
    `${encoded}\n`,
    encoded.replace(/\n$/u, "\r\n"),
    ` ${encoded}`,
  ]) {
    assert.throws(() => decodeSignatureFile(Buffer.from(bad)));
  }
});

test("repository public key is public-only Ed25519 and matches the rotated fingerprint", () => {
  const raw = fs.readFileSync(CANONICAL_PUBLIC_KEY_PATH, "utf8");
  assert.match(raw, /^-----BEGIN PUBLIC KEY-----\n/);
  assert.equal(raw.includes("PRIVATE"), false);
  assert.equal(loadPublicKey(raw).asymmetricKeyType, "ed25519");
  const publicKey = readPublicKeyFile();
  assert.equal(publicKey.asymmetricKeyType, "ed25519");
  // Approved pre-release rotation: the lost key had fingerprint e3eb32ebdc14b953.
  assert.equal(shortPublicKeyFingerprint(publicKey), "c0f641fea4698e12");
});

test("sign CLI matches pinned key, stays quiet about secrets, and verifier rejects tampering", (t) => {
  const material = ephemeralMaterial();
  const other = ephemeralMaterial();
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "vpshub-signing-test-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const manifestPath = path.join(dir, "deps-manifest.json");
  const publicPath = path.join(dir, "public.pem");
  const sigPath = path.join(dir, "deps-manifest.sig");
  fs.writeFileSync(manifestPath, '{"schema_version":1}\n');
  fs.writeFileSync(publicPath, material.publicPem);

  // Exercise the real CLIs from the repository, using only ephemeral test keys.
  const sign = spawnSync(
    process.execPath,
    [path.join(SCRIPTS, "sign_manifest.mjs"), manifestPath, sigPath, "--public-key", publicPath],
    { encoding: "utf8", env: { ...process.env, REGISTRY_SIGNING_KEY: material.secret } },
  );
  assert.equal(sign.status, 0, sign.stderr);
  assert.equal(sign.stdout.includes(material.secret), false);
  assert.equal(sign.stderr.includes(material.secret), false);
  const parsedSignature = decodeSignatureFile(fs.readFileSync(sigPath));
  assert.equal(verifyBytes(fs.readFileSync(manifestPath), parsedSignature, material.publicKey), true);

  const verify = spawnSync(
    process.execPath,
    [path.join(SCRIPTS, "verify_manifest.mjs"), manifestPath, sigPath, "--public-key", publicPath],
    { encoding: "utf8" },
  );
  assert.equal(verify.status, 0, verify.stderr);
  assert.match(verify.stdout, /Ed25519 signature OK/);

  const wrongKey = spawnSync(
    process.execPath,
    [path.join(SCRIPTS, "sign_manifest.mjs"), manifestPath, `${sigPath}.wrong`, "--public-key", publicPath],
    { encoding: "utf8", env: { ...process.env, REGISTRY_SIGNING_KEY: other.secret } },
  );
  assert.notEqual(wrongKey.status, 0);
  assert.match(wrongKey.stderr, /does not match keys\/registry_ed25519_public\.pem/);
  assert.equal(wrongKey.stderr.includes(other.secret), false);
  assert.equal(fs.existsSync(`${sigPath}.wrong`), false);

  fs.appendFileSync(manifestPath, " ");
  const tampered = spawnSync(
    process.execPath,
    [path.join(SCRIPTS, "verify_manifest.mjs"), manifestPath, sigPath, "--public-key", publicPath],
    { encoding: "utf8" },
  );
  assert.notEqual(tampered.status, 0);
  assert.match(tampered.stderr, /FAILED/);

  const missing = spawnSync(process.execPath, [path.join(SCRIPTS, "sign_manifest.mjs"), manifestPath, sigPath, "--public-key", publicPath], {
    encoding: "utf8",
    env: { ...process.env, REGISTRY_SIGNING_KEY: "" },
  });
  assert.notEqual(missing.status, 0);
  assert.match(missing.stderr, /not configured/);
});
