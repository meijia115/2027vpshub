#!/usr/bin/env node
// Independently verify a local release directory or the public primary source:
// signature over raw manifest bytes first, then every asset's SHA-256 and size.
import { createHash, randomUUID } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  CANONICAL_PUBLIC_KEY_PATH,
  decodeSignatureFile,
  readPublicKeyFile,
  verifyBytes,
} from "./lib/ed25519.mjs";

const SAFE_FILENAME_RE = /^[A-Za-z0-9][A-Za-z0-9._+-]{0,127}$/;
const SHA256_RE = /^[0-9a-f]{64}$/;
const SNAPSHOT_TAG_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const UTC_RE = /^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$/;
const ALLOWED_POLICIES = new Set(["pinned", "latest", "semver"]);
const ALLOWED_ARCHES = new Set(["amd64", "arm64", "noarch"]);
const RELEASE_VERSION_RE =
  /^v?(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;
// M4 base software contract. The official upstream release tag is recorded as
// the package version; both architectures must come from the same release.
const BASE_PACKAGE_RULES = {
  xray: {
    repo: "XTLS/Xray-core",
    upgrade: true,
    filename: (version, arch) => `xray-${version}-linux-${arch}.zip`,
  },
  caddy: {
    repo: "caddyserver/caddy",
    upgrade: false,
    filename: (version, arch) => `caddy-${version}-linux-${arch}.tar.gz`,
  },
};
const CONTROL_FILES = new Set([
  "deps-manifest.json",
  "deps-manifest.sig",
  "SHA256SUMS",
]);
const MAX_MANIFEST_BYTES = 16 * 1024 * 1024;
const MAX_SIGNATURE_BYTES = 1024;

function isObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function sha256(bytes) {
  return createHash("sha256").update(bytes).digest("hex");
}

/** Validate the parsed schema after the detached signature has been checked. */
export function validateManifest(manifest) {
  if (!isObject(manifest)) {
    throw new Error("manifest root must be a JSON object");
  }
  if (manifest.schema_version !== 1) {
    throw new Error("manifest schema_version must be 1");
  }
  if (
    typeof manifest.snapshot_tag !== "string" ||
    !SNAPSHOT_TAG_RE.test(manifest.snapshot_tag)
  ) {
    throw new Error("manifest snapshot_tag is invalid");
  }
  if (
    !Number.isSafeInteger(manifest.sequence) ||
    manifest.sequence < 1
  ) {
    throw new Error("manifest sequence must be a positive integer");
  }
  for (const field of ["issued_at", "synced_at"]) {
    if (typeof manifest[field] !== "string" || !UTC_RE.test(manifest[field])) {
      throw new Error(`manifest ${field} must be a UTC timestamp`);
    }
    if (Number.isNaN(Date.parse(manifest[field]))) {
      throw new Error(`manifest ${field} is not a valid date`);
    }
  }
  if (!Array.isArray(manifest.packages) || manifest.packages.length === 0) {
    throw new Error("manifest packages must be a non-empty array");
  }
  const assets = [];
  const slugs = new Set();
  const filenames = new Set(CONTROL_FILES);
  let panel = null;
  let installer = null;
  const basePackages = new Map();
  for (const [packageIndex, pkg] of manifest.packages.entries()) {
    const prefix = `packages[${packageIndex}]`;
    if (!isObject(pkg)) {
      throw new Error(`${prefix} must be an object`);
    }
    for (const required of [
      "slug",
      "display_name",
      "repo",
      "version",
      "policy",
      "upgrade",
      "synced_at",
      "assets",
    ]) {
      if (!(required in pkg)) {
        throw new Error(`${prefix}.${required} is required`);
      }
    }
    if (typeof pkg.slug !== "string" || !/^[a-z0-9][a-z0-9_-]{0,31}$/.test(pkg.slug)) {
      throw new Error(`${prefix}.slug is invalid`);
    }
    if (slugs.has(pkg.slug)) {
      throw new Error(`duplicate package slug: ${pkg.slug}`);
    }
    slugs.add(pkg.slug);
    for (const field of ["display_name", "repo", "version"]) {
      if (typeof pkg[field] !== "string" || pkg[field].trim().length === 0) {
        throw new Error(`${prefix}.${field} must be a non-empty string`);
      }
    }
    if (!ALLOWED_POLICIES.has(pkg.policy)) {
      throw new Error(`${prefix}.policy is unsupported`);
    }
    if (typeof pkg.upgrade !== "boolean") {
      throw new Error(`${prefix}.upgrade must be a boolean`);
    }
    if (typeof pkg.synced_at !== "string" || !UTC_RE.test(pkg.synced_at)) {
      throw new Error(`${prefix}.synced_at must be a UTC timestamp`);
    }
    if (!isObject(pkg.assets) || Object.keys(pkg.assets).length === 0) {
      throw new Error(`${prefix}.assets must be a non-empty object`);
    }
    for (const [arch, asset] of Object.entries(pkg.assets)) {
      if (!ALLOWED_ARCHES.has(arch)) {
        throw new Error(`${prefix}.assets has unsupported architecture ${arch}`);
      }
      if (!isObject(asset)) {
        throw new Error(`${prefix}.assets.${arch} must be an object`);
      }
      const { filename, sha256: digest, size } = asset;
      if (typeof filename !== "string" || !SAFE_FILENAME_RE.test(filename)) {
        throw new Error(`${prefix}.assets.${arch}.filename is unsafe`);
      }
      if (filenames.has(filename)) {
        throw new Error(`duplicate or reserved asset filename: ${filename}`);
      }
      filenames.add(filename);
      if (typeof digest !== "string" || !SHA256_RE.test(digest)) {
        throw new Error(`${prefix}.assets.${arch}.sha256 is invalid`);
      }
      if (!Number.isSafeInteger(size) || size <= 0) {
        throw new Error(`${prefix}.assets.${arch}.size is invalid`);
      }
      assets.push({ filename, sha256: digest, size });
    }
    if (pkg.slug === "vpshub") {
      panel = pkg;
    } else if (pkg.slug === "vpshub-installer") {
      installer = pkg;
    } else if (pkg.slug in BASE_PACKAGE_RULES) {
      basePackages.set(pkg.slug, pkg);
    }
  }
  if (!panel) {
    throw new Error("manifest is missing the vpshub panel package");
  }
  if (panel.upgrade !== true) {
    throw new Error("manifest vpshub package must allow upgrades (upgrade: true)");
  }
  for (const arch of ["amd64", "arm64"]) {
    if (!(arch in panel.assets)) {
      throw new Error(`manifest vpshub package is missing the ${arch} asset`);
    }
  }
  if (!("noarch" in panel.assets) || panel.assets.noarch.filename !== "install.sh") {
    throw new Error("manifest vpshub package is missing the noarch install.sh bootstrap asset");
  }
  if (!installer) {
    throw new Error("manifest is missing the vpshub-installer package");
  }
  if (installer.version !== panel.version) {
    throw new Error("manifest vpshub-installer version must match the vpshub panel version");
  }
  for (const arch of ["amd64", "arm64"]) {
    if (!(arch in installer.assets)) {
      throw new Error(`manifest vpshub-installer package is missing the ${arch} asset`);
    }
    const expectedName = `vpshub-installer-${panel.version}-linux-${arch}`;
    if (installer.assets[arch].filename !== expectedName) {
      throw new Error(`manifest vpshub-installer ${arch} asset must be named ${expectedName}`);
    }
  }
  for (const [slug, rule] of Object.entries(BASE_PACKAGE_RULES)) {
    const pkg = basePackages.get(slug);
    if (!pkg) {
      throw new Error(`manifest is missing the ${slug} base package`);
    }
    if (pkg.repo !== rule.repo) {
      throw new Error(`manifest ${slug} package must use the official repo ${rule.repo}`);
    }
    if (pkg.policy !== "latest") {
      throw new Error(`manifest ${slug} package policy must be \"latest\"`);
    }
    if (pkg.upgrade !== rule.upgrade) {
      throw new Error(`manifest ${slug} package must have upgrade: ${rule.upgrade}`);
    }
    if (typeof pkg.version !== "string" || !RELEASE_VERSION_RE.test(pkg.version)) {
      throw new Error(`manifest ${slug} version must be a stable upstream release tag`);
    }
    const arches = Object.keys(pkg.assets);
    if (
      arches.length !== 2 ||
      !("amd64" in pkg.assets) ||
      !("arm64" in pkg.assets)
    ) {
      throw new Error(
        `manifest ${slug} package must have exactly the amd64 and arm64 assets`,
      );
    }
    for (const arch of ["amd64", "arm64"]) {
      const expectedName = rule.filename(pkg.version, arch);
      if (pkg.assets[arch].filename !== expectedName) {
        throw new Error(`manifest ${slug} ${arch} asset must be named ${expectedName}`);
      }
    }
  }
  return {
    assets,
    packageCount: manifest.packages.length,
    panelVersion: panel.version,
    baseVersions: {
      xray: basePackages.get("xray").version,
      caddy: basePackages.get("caddy").version,
    },
  };
}

/**
 * Verify signature first, then parse and validate the manifest, then check each
 * asset's exact byte length and SHA-256. readAsset may be sync or async.
 */
export async function verifyManifestAndAssets(
  manifestBytes,
  signatureBytes,
  publicKey,
  readAsset,
) {
  const manifestBuffer = Buffer.from(manifestBytes);
  const signature = decodeSignatureFile(Buffer.from(signatureBytes));
  if (!verifyBytes(manifestBuffer, signature, publicKey)) {
    throw new Error("Ed25519 signature does not match exact manifest bytes and pinned key");
  }
  let manifest;
  try {
    manifest = JSON.parse(manifestBuffer.toString("utf8"));
  } catch {
    throw new Error("signature was valid but manifest is not valid UTF-8 JSON");
  }
  const summary = validateManifest(manifest);
  for (const asset of summary.assets) {
    const bytes = Buffer.from(await readAsset(asset));
    if (bytes.length !== asset.size) {
      throw new Error(
        `asset size mismatch for ${asset.filename}: got ${bytes.length}, expected ${asset.size}`,
      );
    }
    if (sha256(bytes) !== asset.sha256) {
      throw new Error(`asset SHA-256 mismatch for ${asset.filename}`);
    }
  }
  return summary;
}

/** Verify the files in a local release directory using the pinned public key. */
export async function verifyDirectory(directory, publicKeyPath = CANONICAL_PUBLIC_KEY_PATH) {
  const publicKey = readPublicKeyFile(publicKeyPath);
  const root = path.resolve(directory);
  const manifestBytes = fs.readFileSync(path.join(root, "deps-manifest.json"));
  const signatureBytes = fs.readFileSync(path.join(root, "deps-manifest.sig"));
  return verifyManifestAndAssets(manifestBytes, signatureBytes, publicKey, async (asset) => {
    if (!SAFE_FILENAME_RE.test(asset.filename)) {
      throw new Error(`unsafe asset filename: ${asset.filename}`);
    }
    const assetPath = path.join(root, asset.filename);
    return fs.readFileSync(assetPath);
  });
}

export function validatePublicBaseURL(text) {
  let url;
  try {
    url = new URL(text);
  } catch {
    throw new Error("base URL is invalid");
  }
  if (url.username || url.password || url.search || url.hash) {
    throw new Error("base URL must not contain credentials, query, or fragment");
  }
  const loopback = new Set(["127.0.0.1", "localhost", "::1", "[::1]"]);
  if (url.protocol === "https:") {
    return url.href.replace(/\/+$/u, "");
  }
  if (url.protocol === "http:" && loopback.has(url.hostname)) {
    return url.href.replace(/\/+$/u, "");
  }
  throw new Error("base URL must use HTTPS (plain HTTP only for loopback tests)");
}

async function fetchLimited(url, maxBytes, fetchImpl) {
  const response = await fetchImpl(url, {
    headers: { "Cache-Control": "no-cache", "Pragma": "no-cache" },
    redirect: "error",
  });
  if (response.status !== 200) {
    throw new Error(`HTTP ${response.status} for ${new URL(url).pathname}`);
  }
  const contentLength = response.headers.get("content-length");
  if (contentLength !== null && Number(contentLength) > maxBytes) {
    throw new Error(`response exceeds ${maxBytes} bytes for ${new URL(url).pathname}`);
  }
  if (!response.body) {
    const bytes = Buffer.from(await response.arrayBuffer());
    if (bytes.length > maxBytes) {
      throw new Error(`response exceeds ${maxBytes} bytes for ${new URL(url).pathname}`);
    }
    return bytes;
  }
  const reader = response.body.getReader();
  const chunks = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) {
        break;
      }
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel();
        throw new Error(`response exceeds ${maxBytes} bytes for ${new URL(url).pathname}`);
      }
      chunks.push(Buffer.from(value));
    }
  } finally {
    reader.releaseLock();
  }
  return Buffer.concat(chunks, total);
}

async function fetchWithRetry(makeURL, maxBytes, options) {
  const attempts = options.fetchAttempts ?? 5;
  const delayMs = options.fetchDelayMs ?? 2000;
  let lastError;
  for (let attempt = 1; attempt <= attempts; attempt += 1) {
    try {
      return await fetchLimited(makeURL(), maxBytes, options.fetchImpl ?? fetch);
    } catch (error) {
      lastError = error;
      if (attempt < attempts && delayMs > 0) {
        await new Promise((resolve) => setTimeout(resolve, delayMs));
      }
    }
  }
  throw lastError;
}

/** Download from a primary-source HTTPS base and independently verify everything. */
export async function verifyBaseURL(baseURL, options = {}) {
  const base = validatePublicBaseURL(baseURL);
  const publicKey = readPublicKeyFile(options.publicKeyPath ?? CANONICAL_PUBLIC_KEY_PATH);
  const nonce = () => `${Date.now()}-${randomUUID()}`;
  const manifestURL = () => `${base}/deps-manifest.json?verify=${nonce()}`;
  const signatureURL = () => `${base}/deps-manifest.sig?verify=${nonce()}`;
  const manifestBytes = await fetchWithRetry(manifestURL, MAX_MANIFEST_BYTES, options);
  const signatureBytes = await fetchWithRetry(signatureURL, MAX_SIGNATURE_BYTES, options);
  return verifyManifestAndAssets(manifestBytes, signatureBytes, publicKey, async (asset) => {
    if (!SAFE_FILENAME_RE.test(asset.filename)) {
      throw new Error(`unsafe asset filename: ${asset.filename}`);
    }
    const assetURL = () => `${base}/${encodeURIComponent(asset.filename)}?verify=${nonce()}`;
    // Read at most one byte beyond the signed size; the exact size and hash are
    // checked afterwards. This also works for future multi-megabyte packages.
    return fetchWithRetry(assetURL, asset.size + 1, options);
  });
}

function parseCLI(argv) {
  const options = { directory: null, baseURL: null, publicKeyPath: CANONICAL_PUBLIC_KEY_PATH };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--dir" && argv[i + 1]) {
      options.directory = argv[i + 1];
      i += 1;
    } else if (arg === "--base-url" && argv[i + 1]) {
      options.baseURL = argv[i + 1];
      i += 1;
    } else if (arg === "--public-key" && argv[i + 1]) {
      options.publicKeyPath = argv[i + 1];
      i += 1;
    } else if (arg === "--help" || arg === "-h") {
      options.help = true;
    } else {
      throw new Error(
        "usage: verify_release.mjs --dir <release-dir> | --base-url <https-base> [--public-key <pem>]",
      );
    }
  }
  if (!options.help && ((options.directory && options.baseURL) || (!options.directory && !options.baseURL))) {
    throw new Error("choose exactly one of --dir or --base-url");
  }
  return options;
}

async function main() {
  const options = parseCLI(process.argv.slice(2));
  if (options.help) {
    console.log("usage: verify_release.mjs --dir <release-dir> | --base-url <https-base> [--public-key <pem>]");
    return;
  }
  const source = options.baseURL ?? options.directory;
  const summary = options.baseURL
    ? await verifyBaseURL(options.baseURL, { publicKeyPath: options.publicKeyPath })
    : await verifyDirectory(options.directory, options.publicKeyPath);
  console.log(`[verify-release] Ed25519 signature OK (${source})`);
  console.log(
    `[verify-release] vpshub ${summary.panelVersion}: ${summary.packageCount} package(s), ${summary.assets.length} asset(s) match SHA-256 and size`,
  );
  console.log(
    `[verify-release] base packages: xray ${summary.baseVersions.xray}, caddy ${summary.baseVersions.caddy} (official repos, amd64/arm64, upgrade policy checked)`,
  );
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main().catch((error) => {
    console.error(`[verify-release] FAILED: ${error.message}`);
    process.exitCode = 1;
  });
}
