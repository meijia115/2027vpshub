// Ed25519 signing/verification primitives for the VPS Hub registry.
// Only public keys, signatures, and test-generated keys ever belong in logs.
import {
  createHash,
  createPrivateKey,
  createPublicKey,
  sign,
  verify,
} from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const HERE = path.dirname(fileURLToPath(import.meta.url));
export const REPOSITORY_ROOT = path.resolve(HERE, "..", "..");
export const CANONICAL_PUBLIC_KEY_PATH = path.join(
  REPOSITORY_ROOT,
  "keys",
  "registry_ed25519_public.pem",
);

const BASE64_RE = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;
const PRIVATE_PEM_BEGIN = "-----BEGIN PRIVATE KEY-----";
const PRIVATE_PEM_END = "-----END PRIVATE KEY-----";

/** Decode canonical, padded base64. Buffer.from alone silently accepts junk. */
export function decodeBase64Strict(text, label) {
  if (
    typeof text !== "string" ||
    text.length === 0 ||
    text.length % 4 !== 0 ||
    !BASE64_RE.test(text)
  ) {
    throw new Error(`${label ?? "value"} is not canonical base64`);
  }
  const bytes = Buffer.from(text, "base64");
  if (bytes.toString("base64") !== text) {
    throw new Error(`${label ?? "value"} is not canonical base64`);
  }
  return bytes;
}

/**
 * Load a GitHub Secret supplied as one line of base64(PKCS#8 PEM).
 * Error messages never echo the supplied value.
 */
export function loadPrivateKeyFromSecret(secret) {
  if (typeof secret !== "string" || secret.length === 0) {
    throw new Error("REGISTRY_SIGNING_KEY secret is not configured");
  }
  const line = secret.replace(/[\r\n]+$/u, "");
  if (line.length === 0 || /[\r\n]/u.test(line)) {
    throw new Error("REGISTRY_SIGNING_KEY must be exactly one base64 line");
  }
  if (line.includes("BEGIN ")) {
    throw new Error(
      "REGISTRY_SIGNING_KEY must be one-line base64(PKCS#8 PEM), not raw PEM",
    );
  }
  const decoded = decodeBase64Strict(line, "REGISTRY_SIGNING_KEY");
  let pem;
  try {
    pem = new TextDecoder("utf-8", { fatal: true }).decode(decoded);
  } catch {
    throw new Error("REGISTRY_SIGNING_KEY does not decode to UTF-8 PEM");
  }
  if (
    !pem.startsWith(`${PRIVATE_PEM_BEGIN}\n`) ||
    !pem.trimEnd().endsWith(PRIVATE_PEM_END)
  ) {
    throw new Error(
      "REGISTRY_SIGNING_KEY must contain a PKCS#8 PEM private key",
    );
  }
  let key;
  try {
    key = createPrivateKey({ key: pem, format: "pem", type: "pkcs8" });
  } catch {
    throw new Error("REGISTRY_SIGNING_KEY could not be loaded as a PKCS#8 key");
  }
  if (key.asymmetricKeyType !== "ed25519") {
    throw new Error("REGISTRY_SIGNING_KEY is not an Ed25519 private key");
  }
  return key;
}

/** Return the canonical SPKI PEM text (UTF-8, LF, one trailing newline). */
export function publicKeyToPem(publicKey) {
  const exported = publicKey.export({ type: "spki", format: "pem" });
  if (typeof exported !== "string") {
    throw new Error("failed to export SPKI public key as PEM");
  }
  return `${exported.trimEnd()}\n`;
}

/** Parse a public PEM and insist it is an Ed25519 SPKI key. */
export function loadPublicKey(pem) {
  let key;
  try {
    key = createPublicKey(pem);
  } catch {
    throw new Error("registry public key could not be parsed");
  }
  if (key.asymmetricKeyType !== "ed25519") {
    throw new Error("registry public key is not an Ed25519 key");
  }
  return key;
}

/** Refuse to sign with a private key that does not belong to the pinned public key. */
export function assertKeyMatchesPublicKey(privateKey, publicPem) {
  const expected = loadPublicKey(publicPem);
  const actual = createPublicKey(privateKey);
  const expectedDer = expected.export({ type: "spki", format: "der" });
  const actualDer = actual.export({ type: "spki", format: "der" });
  if (!Buffer.from(actualDer).equals(Buffer.from(expectedDer))) {
    throw new Error(
      "REGISTRY_SIGNING_KEY does not match keys/registry_ed25519_public.pem",
    );
  }
}

/** Sign exact bytes. Ed25519 uses a null digest algorithm in Node's API. */
export function signBytes(data, privateKey) {
  if (!Buffer.isBuffer(data)) {
    throw new TypeError("manifest data must be a Buffer");
  }
  const signature = sign(null, data, privateKey);
  if (signature.length !== 64) {
    throw new Error("unexpected Ed25519 signature length");
  }
  return signature;
}

/** Canonical on-disk signature: one base64 line followed by LF. */
export function encodeSignatureFile(signature) {
  if (!Buffer.isBuffer(signature) || signature.length !== 64) {
    throw new Error("unexpected Ed25519 signature length");
  }
  return `${signature.toString("base64")}\n`;
}

/** Parse canonical signature file bytes, rejecting extra lines or junk. */
export function decodeSignatureFile(fileBytes) {
  const text = Buffer.from(fileBytes).toString("utf8");
  if (!Buffer.from(text, "utf8").equals(Buffer.from(fileBytes))) {
    throw new Error("signature file is not valid UTF-8");
  }
  const line = text.endsWith("\n") ? text.slice(0, -1) : text;
  if (line.length === 0 || /[\r\n]/u.test(line)) {
    throw new Error("signature file must contain exactly one base64 line");
  }
  const signature = decodeBase64Strict(line, "signature");
  if (signature.length !== 64) {
    throw new Error(`bad Ed25519 signature length: ${signature.length}`);
  }
  return signature;
}

/** Verify exact manifest bytes against a public key and parsed file signature. */
export function verifyBytes(data, signature, publicKey) {
  if (!Buffer.isBuffer(data) || !Buffer.isBuffer(signature)) {
    throw new TypeError("data and signature must be Buffers");
  }
  if (signature.length !== 64) {
    return false;
  }
  return verify(null, data, publicKey, signature);
}

export function shortPublicKeyFingerprint(publicKey) {
  const der = publicKey.export({ type: "spki", format: "der" });
  return createHash("sha256").update(Buffer.from(der)).digest("hex").slice(0, 16);
}

export function readPublicKeyFile(publicKeyPath = CANONICAL_PUBLIC_KEY_PATH) {
  return loadPublicKey(fs.readFileSync(publicKeyPath, "utf8"));
}
