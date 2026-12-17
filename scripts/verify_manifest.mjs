#!/usr/bin/env node
// Verify a detached Ed25519 signature over exact manifest bytes.
import fs from "node:fs";
import {
  CANONICAL_PUBLIC_KEY_PATH,
  decodeSignatureFile,
  readPublicKeyFile,
  verifyBytes,
} from "./lib/ed25519.mjs";

function parseArgs(argv) {
  if (argv.length === 2) {
    return { manifestPath: argv[0], sigPath: argv[1], publicKeyPath: CANONICAL_PUBLIC_KEY_PATH };
  }
  if (argv.length === 4 && argv[2] === "--public-key") {
    return { manifestPath: argv[0], sigPath: argv[1], publicKeyPath: argv[3] };
  }
  throw new Error(
    "usage: verify_manifest.mjs <manifest.json> <manifest.sig> [--public-key <pem>]",
  );
}

try {
  const { manifestPath, sigPath, publicKeyPath } = parseArgs(
    process.argv.slice(2),
  );
  const publicKey = readPublicKeyFile(publicKeyPath);
  const manifest = fs.readFileSync(manifestPath);
  const signature = decodeSignatureFile(fs.readFileSync(sigPath));
  if (!verifyBytes(manifest, signature, publicKey)) {
    throw new Error("Ed25519 signature does not match manifest and pinned key");
  }
  console.log("[verify] Ed25519 signature OK");
} catch (error) {
  console.error(`[verify] FAILED: ${error.message}`);
  process.exitCode = 1;
}
