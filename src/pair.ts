/**
 * CCC Pair — Pairing protocol: 5-letter codes, SAS derivation, pending pair storage.
 *
 * Pairing is a two-step dance:
 *   1. Initiator generates a 5-letter code (CSPRNG, 23-char alphabet — no i/l/o)
 *   2. Joiner enters code, both exchange public keys, both derive the same SAS
 *   3. Users verify SAS out-of-band (voice, Signal, face-to-face)
 *   4. On confirmation, both sides save each other as known peers
 *
 * Alphabet: 23 chars, no i/l/o (visual ambiguity with 1/0). 23^5 ~ 6.4M codes.
 * SAS: SHA-512 (nacl.hash) of sorted+concatenated peer IDs, first 4 bytes as "xx:xx:xx:xx".
 * Pending pairs expire after 5 minutes.
 *
 * All functions accept an optional `dir` parameter for testability (temp dirs in tests).
 */

import nacl from "tweetnacl";
import {
  mkdirSync,
  readFileSync,
  writeFileSync,
  existsSync,
} from "node:fs";
import { join } from "node:path";

/** 23-char alphabet: lowercase, no i/l/o (visual ambiguity with 1/0). */
export const PAIR_ALPHABET = "abcdefghjkmnpqrstuvwxyz";

/** Pair codes are 5 characters. 23^5 ~ 6.4M codes. */
export const PAIR_CODE_LENGTH = 5;

/** Pending pairs expire after 5 minutes (300,000 ms). */
export const PAIR_EXPIRY_MS = 300_000;

const PENDING_PAIRS_FILE = "pending_pairs.json";
const DIR_MODE = 0o700;

const DEFAULT_DIR = join(
  process.env["HOME"] ?? process.env["USERPROFILE"] ?? ".",
  ".ccc",
);

/** A pending pairing request stored on disk. */
export interface PendingPair {
  /** 5-letter pair code */
  code: string;
  /** Our ed25519 peer ID (base58) */
  ourPeerId: string;
  /** Our x25519 public key (base58) for encryption */
  ourBoxPublicKey: string;
  /** Our reachable address */
  host: string;
  /** Our WebSocket port */
  port: number;
  /** Unix ms when created */
  createdAt: number;
  /** Unix ms when this pair expires */
  expiresAt: number;
}

/**
 * Generate a 5-letter pair code using CSPRNG.
 *
 * Uses nacl.randomBytes for cryptographic randomness.
 * Each character is drawn uniformly from the 23-char alphabet
 * via rejection sampling to eliminate modulo bias (256 % 23 != 0).
 */
export function generatePairCode(): string {
  const alphabetLen = PAIR_ALPHABET.length; // 23
  const maxUnbiased = 256 - (256 % alphabetLen); // 253
  let code = "";
  while (code.length < PAIR_CODE_LENGTH) {
    const byte = nacl.randomBytes(1)[0]!;
    if (byte < maxUnbiased) {
      code += PAIR_ALPHABET[byte % alphabetLen];
    }
  }
  return code;
}

/**
 * Validate a pair code: must be exactly 5 chars, all from PAIR_ALPHABET.
 */
export function isValidPairCode(code: string): boolean {
  if (typeof code !== "string" || code.length !== PAIR_CODE_LENGTH) {
    return false;
  }
  for (let i = 0; i < code.length; i++) {
    if (!PAIR_ALPHABET.includes(code[i]!)) {
      return false;
    }
  }
  return true;
}

/**
 * Derive SAS (Short Authentication String) from two peers' identity and box keys.
 *
 * Binds both ed25519 identity keys (peerIds) AND x25519 encryption keys (boxPublicKeys)
 * into the SAS, preventing an attacker from substituting box keys without detection.
 *
 * Deterministic and symmetric: deriveSAS(a, boxA, b, boxB) === deriveSAS(b, boxB, a, boxA).
 *
 * Algorithm:
 *   1. Pair each peerId with its boxPublicKey
 *   2. Sort pairs by peerId lexicographically
 *   3. Concatenate all four values and encode as UTF-8
 *   4. SHA-512 via nacl.hash (tweetnacl provides SHA-512, not SHA-256)
 *   5. Take first 4 bytes — 32 bits of verification entropy
 *   6. Format as "xx:xx:xx:xx" (colon-separated hex pairs)
 */
export function deriveSAS(
  peerIdA: string,
  boxPublicKeyA: string,
  peerIdB: string,
  boxPublicKeyB: string,
): string {
  // Sort by peerId to ensure symmetry
  const pairs = [
    [peerIdA, boxPublicKeyA],
    [peerIdB, boxPublicKeyB],
  ].sort((a, b) => a[0]!.localeCompare(b[0]!));
  const input = new TextEncoder().encode(
    pairs[0]![0]! + pairs[0]![1]! + pairs[1]![0]! + pairs[1]![1]!,
  );
  const hash = nacl.hash(input); // 64 bytes SHA-512
  const sas = Array.from(hash.slice(0, 4))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join(":");
  return sas;
}

// ---------------------------------------------------------------------------
// Pending pair storage — JSON file at {dir}/pending_pairs.json
// ---------------------------------------------------------------------------

type PendingPairsMap = Record<string, PendingPair>;

function pendingPairsPath(dir: string): string {
  return join(dir, PENDING_PAIRS_FILE);
}

function loadPendingPairsFile(dir: string): PendingPairsMap {
  const filePath = pendingPairsPath(dir);
  if (!existsSync(filePath)) {
    return {};
  }
  try {
    const raw = readFileSync(filePath, "utf-8");
    return JSON.parse(raw) as PendingPairsMap;
  } catch {
    return {};
  }
}

function savePendingPairsFile(dir: string, data: PendingPairsMap): void {
  mkdirSync(dir, { recursive: true, mode: DIR_MODE });
  writeFileSync(pendingPairsPath(dir), JSON.stringify(data, null, 2));
}

function isFresh(pair: PendingPair, nowMs: number): boolean {
  return nowMs < pair.expiresAt;
}

/**
 * Store a pending pair. Sweeps expired entries as a side effect.
 *
 * @param pair - The pending pair to store.
 * @param dir  - Storage directory (defaults to ~/.ccc/).
 * @param now  - Current time in ms (for testing).
 */
export function storePendingPair(
  pair: PendingPair,
  dir?: string,
  now?: number,
): void {
  const targetDir = dir ?? DEFAULT_DIR;
  const nowMs = now ?? Date.now();
  const data = loadPendingPairsFile(targetDir);

  // Sweep expired entries while we're here
  const live: PendingPairsMap = {};
  for (const [code, entry] of Object.entries(data)) {
    if (isFresh(entry, nowMs)) {
      live[code] = entry;
    }
  }

  live[pair.code] = pair;
  savePendingPairsFile(targetDir, live);
}

/**
 * Look up a pending pair by code. Returns null if absent or expired.
 *
 * @param code - The 5-letter pair code.
 * @param dir  - Storage directory (defaults to ~/.ccc/).
 * @param now  - Current time in ms (for testing).
 */
export function lookupPendingPair(
  code: string,
  dir?: string,
  now?: number,
): PendingPair | null {
  const targetDir = dir ?? DEFAULT_DIR;
  const nowMs = now ?? Date.now();
  const data = loadPendingPairsFile(targetDir);
  const record = data[code];
  if (record === undefined) {
    return null;
  }
  if (!isFresh(record, nowMs)) {
    return null;
  }
  return record;
}

/**
 * Consume (look up + delete) a pending pair. One-use: the pair is removed
 * from storage even if it is returned successfully.
 *
 * Returns null if absent or expired.
 *
 * @param code - The 5-letter pair code.
 * @param dir  - Storage directory (defaults to ~/.ccc/).
 * @param now  - Current time in ms (for testing).
 */
export function consumePendingPair(
  code: string,
  dir?: string,
  now?: number,
): PendingPair | null {
  const targetDir = dir ?? DEFAULT_DIR;
  const nowMs = now ?? Date.now();
  const data = loadPendingPairsFile(targetDir);
  const record = data[code];

  if (record === undefined) {
    return null;
  }

  // Always remove the record from storage (consumed or expired)
  delete data[code];
  savePendingPairsFile(targetDir, data);

  if (!isFresh(record, nowMs)) {
    return null;
  }

  return record;
}
