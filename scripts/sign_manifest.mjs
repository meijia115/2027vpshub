#!/usr/bin/env node
// Sign the exact bytes of deps-manifest.json using the pinned Ed25519 public key.
import fs from "node:fs";
import path from "node:path";
import {
  CANONICAL_PUBLIC_KEY_PATH,
  assertKeyMatchesPublicKey,
  encodeSignatureFile,
  loadPrivateKeyFromSecret,
  signBytes,
} from "./lib/ed25519.mjs";

function usage() {
  return "usage: sign_manifest.mjs <manifest.json> <out.sig> [--public-key <pem>]";
}

function parseArgs(argv) {
  const positional = [];
  let publicKeyPath = CANONICAL_PUBLIC_KEY_PATH;
  for (let i = 0; i < argv.length; i += 1) {
    if (argv[i] === "--public-key") {
      if (!argv[i + 1] || publicKeyPath !== CANONICAL_PUBLIC_KEY_PATH) {
        throw new Error(usage());
      }
      publicKeyPath = argv[i + 1];
      i += 1;
    } else if (argv[i].startsWith("--")) {
      throw new Error(usage());
    } else {
      positional.push(argv[i]);
    }
  }
  if (positional.length !== 2) {
    throw new Error(usage());
  }
  return { manifestPath: positional[0], sigPath: positional[1], publicKeyPath };
}

function main() {
  const { manifestPath, sigPath, publicKeyPath } = parseArgs(
    process.argv.slice(2),
  );
  const privateKey = loadPrivateKeyFromSecret(
    process.env.REGISTRY_SIGNING_KEY ?? "",
  );
  const publicPem = fs.readFileSync(publicKeyPath, "utf8");
  assertKeyMatchesPublicKey(privateKey, publicPem);
  const manifest = fs.readFileSync(manifestPath);
  if (manifest.length === 0) {
    throw new Error("manifest is empty");
  }
  const signature = signBytes(manifest, privateKey);
  const tmpPath = `${sigPath}.tmp-${process.pid}`;
  try {
    fs.writeFileSync(tmpPath, encodeSignatureFile(signature), { mode: 0o644 });
    fs.renameSync(tmpPath, sigPath);
  } finally {
    fs.rmSync(tmpPath, { force: true });
  }
  console.log(
    `[sign] Ed25519 signature written (${manifest.length} manifest bytes -> ${path.basename(sigPath)})`,
  );
}

try {
  main();
} catch (error) {
  console.error(`[sign] ERROR: ${error.message}`);
  process.exitCode = 1;
}
