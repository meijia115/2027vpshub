#!/usr/bin/env node
// CI preflight: validate the secret and prove it belongs to the pinned public key.
import fs from "node:fs";
import {
  CANONICAL_PUBLIC_KEY_PATH,
  assertKeyMatchesPublicKey,
  loadPrivateKeyFromSecret,
  shortPublicKeyFingerprint,
} from "./lib/ed25519.mjs";
import { createPublicKey } from "node:crypto";

try {
  const privateKey = loadPrivateKeyFromSecret(
    process.env.REGISTRY_SIGNING_KEY ?? "",
  );
  assertKeyMatchesPublicKey(
    privateKey,
    fs.readFileSync(CANONICAL_PUBLIC_KEY_PATH, "utf8"),
  );
  const publicKey = createPublicKey(privateKey);
  console.log(
    `[preflight] signing key format OK; matches pinned Ed25519 public key (fingerprint ${shortPublicKeyFingerprint(publicKey)})`,
  );
} catch (error) {
  console.error(`[preflight] ${error.message}`);
  process.exitCode = 1;
}
