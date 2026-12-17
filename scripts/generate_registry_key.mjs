#!/usr/bin/env node
// One-time key generation. Never prints or logs private key material.
import fs from "node:fs";
import path from "node:path";
import { generateKeyPairSync } from "node:crypto";
import { publicKeyToPem } from "./lib/ed25519.mjs";

try {
  const args = process.argv.slice(2);
  if (args.length !== 4 || args[0] !== "--public-out" || args[2] !== "--private-out") {
    throw new Error(
      "usage: generate_registry_key.mjs --public-out <spki.pem> --private-out <protected-one-line-base64-file>",
    );
  }
  const publicOut = path.resolve(args[1]);
  const privateOut = path.resolve(args[3]);
  if (publicOut === privateOut) {
    throw new Error("public and private output paths must differ");
  }
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const publicPem = publicKeyToPem(publicKey);
  const privatePem = privateKey.export({ type: "pkcs8", format: "pem" });
  if (
    typeof privatePem !== "string" ||
    !privatePem.startsWith("-----BEGIN PRIVATE KEY-----\n") ||
    !privatePem.trimEnd().endsWith("-----END PRIVATE KEY-----")
  ) {
    throw new Error("unexpected private key export format");
  }
  const secretLine = Buffer.from(privatePem, "utf8").toString("base64");
  if (secretLine.includes("\n") || secretLine.includes("\r")) {
    throw new Error("secret encoding was not a single line");
  }
  fs.mkdirSync(path.dirname(publicOut), { recursive: true });
  fs.writeFileSync(publicOut, publicPem, { flag: "wx", mode: 0o644 });
  try {
    // "wx" refuses to overwrite an existing key. The caller must have already
    // restricted the parent directory's ACL on Windows / mode on Unix.
    fs.writeFileSync(privateOut, `${secretLine}\n`, { flag: "wx", mode: 0o600 });
  } catch (error) {
    fs.rmSync(publicOut, { force: true });
    throw error;
  }
  console.log(`[keygen] new Ed25519 key pair generated`);
  console.log(`[keygen] public SPKI PEM written: ${publicOut}`);
  console.log(`[keygen] one-line base64 secret written to protected file: ${privateOut}`);
  console.log(`[keygen] private key material was not printed; back it up offline and delete after configuring GitHub`);
} catch (error) {
  console.error(`[keygen] ERROR: ${error.message}`);
  process.exitCode = 1;
}
