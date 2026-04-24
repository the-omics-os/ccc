/**
 * CCC Identity — Ed25519 + X25519 keypair management.
 *
 * Generates, saves, and loads keypairs via tweetnacl.
 * Peer identity = bs58(ed25519 publicKey). No multicodec prefix, no did:key.
 *
 * Ed25519 keypair: signing and identity.
 * X25519 keypair: Diffie-Hellman key exchange and encryption.
 *
 * Storage: ~/.ccc/identity.key — v2 format, 65 bytes total:
 *   byte  0:     0x02 version byte
 *   bytes 1-32:  ed25519 seed (32 bytes)
 *   bytes 33-64: x25519 secret key (32 bytes)
 *
 * Legacy migration: if a 64-byte file (v1 / Phase 1) is detected, the loader
 * generates a fresh x25519 keypair, rewrites the file as v2, and logs a
 * warning to stderr. This prevents the Phase 1 confidentiality bug where
 * ed25519 public key bytes were misinterpreted as the x25519 secret.
 */

import nacl from "tweetnacl";
import bs58 from "bs58";
import { mkdirSync, writeFileSync, readFileSync, chmodSync } from "node:fs";
import { join } from "node:path";

/** An ed25519 + x25519 identity with its derived base58 peer ID. */
export interface Identity {
  /** 32-byte ed25519 public key */
  publicKey: Uint8Array;
  /** 64-byte ed25519 secret key (seed || publicKey) */
  secretKey: Uint8Array;
  /** bs58(publicKey) — typically ~44 characters */
  peerId: string;
  /** 32-byte x25519 public key (encryption) */
  boxPublicKey: Uint8Array;
  /** 32-byte x25519 secret key (encryption) */
  boxSecretKey: Uint8Array;
}

const IDENTITY_FILE = "identity.key";
const FORMAT_VERSION = 0x02;
const V2_SIZE = 65; // 1 version byte + 32 seed + 32 x25519 secret
const LEGACY_SIZE = 64; // 32 seed + 32 (x25519 secret OR ed25519 pubkey)
const DIR_MODE = 0o700;
const FILE_MODE = 0o600;
const DEFAULT_DIR = join(
  process.env["HOME"] ?? process.env["USERPROFILE"] ?? ".",
  ".ccc",
);

/** Generate a fresh ed25519 + x25519 keypair. */
export function generateIdentity(): Identity {
  const signKp = nacl.sign.keyPair();
  const boxKp = nacl.box.keyPair();
  return {
    publicKey: signKp.publicKey,
    secretKey: signKp.secretKey,
    peerId: bs58.encode(signKp.publicKey),
    boxPublicKey: boxKp.publicKey,
    boxSecretKey: boxKp.secretKey,
  };
}

/** Encode a 32-byte ed25519 public key as a base58 peer ID. */
export function peerIdFromPublicKey(publicKey: Uint8Array): string {
  if (publicKey.length !== 32) {
    throw new Error(
      `ed25519 public key must be 32 bytes, got ${publicKey.length}`,
    );
  }
  return bs58.encode(publicKey);
}

/** Decode a base58 peer ID back to a 32-byte ed25519 public key. */
export function publicKeyFromPeerId(peerId: string): Uint8Array {
  const bytes = bs58.decode(peerId);
  if (bytes.length !== 32) {
    throw new Error(
      `decoded peer ID must be 32 bytes, got ${bytes.length}`,
    );
  }
  return bytes;
}

/**
 * Save an identity to disk.
 * Writes v2 format: 65 bytes = 0x02 version + 32-byte ed25519 seed + 32-byte x25519 secret key.
 * File mode 0o600. Directory mode 0o700 (created if absent).
 */
export function saveIdentity(identity: Identity, dir?: string): void {
  const targetDir = dir ?? DEFAULT_DIR;
  mkdirSync(targetDir, { recursive: true, mode: DIR_MODE });
  const filePath = join(targetDir, IDENTITY_FILE);

  // Pack v2: version byte + ed25519 seed (first 32 bytes of secretKey) + x25519 secret (32 bytes)
  const packed = new Uint8Array(V2_SIZE);
  packed[0] = FORMAT_VERSION;
  packed.set(identity.secretKey.subarray(0, 32), 1);   // ed25519 seed
  packed.set(identity.boxSecretKey, 33);                // x25519 secret
  writeFileSync(filePath, packed);

  try {
    chmodSync(filePath, FILE_MODE);
  } catch {
    // chmod may fail on non-POSIX systems — acceptable
  }
}

/**
 * Load an identity from disk.
 *
 * v2 format (65 bytes): 0x02 + 32-byte ed25519 seed + 32-byte x25519 secret.
 * Legacy format (64 bytes): auto-migrated to v2 with a fresh x25519 keypair.
 */
export function loadIdentity(dir?: string): Identity {
  const targetDir = dir ?? DEFAULT_DIR;
  const filePath = join(targetDir, IDENTITY_FILE);
  const raw = readFileSync(filePath);
  const packed = new Uint8Array(raw);

  if (packed.length === V2_SIZE && packed[0] === FORMAT_VERSION) {
    // v2 format: version byte + seed + x25519 secret
    const seed = packed.slice(1, 33);
    const boxSecretKey = packed.slice(33, 65);
    const signKp = nacl.sign.keyPair.fromSeed(seed);
    const boxPublicKey = nacl.scalarMult.base(boxSecretKey);

    return {
      publicKey: signKp.publicKey,
      secretKey: signKp.secretKey,
      peerId: bs58.encode(signKp.publicKey),
      boxPublicKey,
      boxSecretKey,
    };
  }

  if (packed.length === LEGACY_SIZE) {
    // Legacy 64-byte file — seed is bytes 0-31, bytes 32-63 are UNTRUSTED
    // (could be ed25519 public key from Phase 1). Generate a fresh x25519 keypair.
    console.error(
      "[ccc] WARNING: legacy identity.key detected (64 bytes). " +
      "Generating fresh x25519 keypair and migrating to v2 format.",
    );
    const seed = packed.slice(0, 32);
    const signKp = nacl.sign.keyPair.fromSeed(seed);
    const boxKp = nacl.box.keyPair();

    const identity: Identity = {
      publicKey: signKp.publicKey,
      secretKey: signKp.secretKey,
      peerId: bs58.encode(signKp.publicKey),
      boxPublicKey: boxKp.publicKey,
      boxSecretKey: boxKp.secretKey,
    };

    // Auto-migrate: rewrite as v2
    saveIdentity(identity, targetDir);
    return identity;
  }

  throw new Error(
    `identity.key has invalid size: expected ${V2_SIZE} (v2) or ${LEGACY_SIZE} (legacy), got ${packed.length}`,
  );
}
