/**
 * CCC Peers — Known peer storage and shared key derivation.
 *
 * After a successful pairing, both sides save each other as known peers.
 * Each peer is stored as a JSON file at ~/.ccc/peers/{peerId}.json.
 *
 * KnownPeer stores the peer's ed25519 peerId, x25519 boxPublicKey (both base58),
 * a human-friendly name, pairing timestamp, and transport hints.
 *
 * getSharedKey() derives the X25519 shared secret between our identity and
 * a known peer, reusing deriveSharedKey from encrypt.ts.
 */

import bs58 from "bs58";
import {
  mkdirSync,
  readFileSync,
  writeFileSync,
  readdirSync,
  unlinkSync,
  existsSync,
} from "node:fs";
import { join, resolve } from "node:path";
import type { Identity } from "./identity.ts";
import { publicKeyFromPeerId } from "./identity.ts";
import { deriveSharedKey } from "./encrypt.ts";

const DIR_MODE = 0o700;
const PEERS_DIR = "peers";

const DEFAULT_DIR = join(
  process.env["HOME"] ?? process.env["USERPROFILE"] ?? ".",
  ".ccc",
);

/** How to reach a peer over the network. */
export interface TransportHint {
  type: "direct" | "relay";
  host: string;
  port: number;
}

/** A paired peer stored on disk. */
export interface KnownPeer {
  /** ed25519 peer ID (base58) */
  peerId: string;
  /** x25519 public key (base58) for encryption */
  boxPublicKey: string;
  /** Human-friendly label */
  name: string;
  /** Unix ms when pairing was completed */
  pairedAt: number;
  /** How to reach this peer */
  transportHints: TransportHint[];
}

function peersDir(dir: string): string {
  return join(dir, PEERS_DIR);
}

function validatePeerId(peerId: string): void {
  publicKeyFromPeerId(peerId);
  if (peerId.includes("/") || peerId.includes("\\") || peerId.includes("..")) {
    throw new Error("invalid peerId: contains path separators");
  }
}

function peerFilePath(dir: string, peerId: string): string {
  validatePeerId(peerId);
  const pDir = peersDir(dir);
  const filePath = join(pDir, `${peerId}.json`);
  const resolved = resolve(filePath);
  const resolvedDir = resolve(pDir);
  if (!resolved.startsWith(resolvedDir + "/") && resolved !== resolvedDir) {
    throw new Error("invalid peerId: path escapes peers directory");
  }
  return filePath;
}

/**
 * Save a known peer to disk.
 *
 * Writes to {dir}/peers/{peerId}.json. Creates the peers/ directory if absent.
 *
 * @param peer - The peer to save.
 * @param dir  - Storage directory (defaults to ~/.ccc/).
 */
export function savePeer(peer: KnownPeer, dir?: string): void {
  const targetDir = dir ?? DEFAULT_DIR;
  const pDir = peersDir(targetDir);
  mkdirSync(pDir, { recursive: true, mode: DIR_MODE });
  const filePath = peerFilePath(targetDir, peer.peerId);
  writeFileSync(filePath, JSON.stringify(peer, null, 2));
}

/**
 * Load a known peer by peerId.
 *
 * @param peerId - The base58 ed25519 peer ID.
 * @param dir    - Storage directory (defaults to ~/.ccc/).
 * @returns The peer, or null if not found.
 */
export function loadPeer(peerId: string, dir?: string): KnownPeer | null {
  const targetDir = dir ?? DEFAULT_DIR;
  let filePath: string;
  try {
    filePath = peerFilePath(targetDir, peerId);
  } catch {
    return null;
  }
  if (!existsSync(filePath)) {
    return null;
  }
  try {
    const raw = readFileSync(filePath, "utf-8");
    return JSON.parse(raw) as KnownPeer;
  } catch {
    return null;
  }
}

/**
 * List all known peers.
 *
 * Reads every .json file in {dir}/peers/. Silently skips malformed files.
 *
 * @param dir - Storage directory (defaults to ~/.ccc/).
 * @returns Array of known peers (may be empty).
 */
export function listPeers(dir?: string): KnownPeer[] {
  const targetDir = dir ?? DEFAULT_DIR;
  const pDir = peersDir(targetDir);
  if (!existsSync(pDir)) {
    return [];
  }
  const peers: KnownPeer[] = [];
  const files = readdirSync(pDir);
  for (const file of files) {
    if (!file.endsWith(".json")) continue;
    try {
      const raw = readFileSync(join(pDir, file), "utf-8");
      const peer = JSON.parse(raw) as KnownPeer;
      peers.push(peer);
    } catch {
      // skip malformed files
    }
  }
  return peers;
}

/**
 * Remove a known peer by peerId.
 *
 * Deletes {dir}/peers/{peerId}.json. No-op if the peer doesn't exist.
 *
 * @param peerId - The base58 ed25519 peer ID to remove.
 * @param dir    - Storage directory (defaults to ~/.ccc/).
 */
export function removePeer(peerId: string, dir?: string): void {
  const targetDir = dir ?? DEFAULT_DIR;
  let filePath: string;
  try {
    filePath = peerFilePath(targetDir, peerId);
  } catch {
    return;
  }
  if (existsSync(filePath)) {
    unlinkSync(filePath);
  }
}

/**
 * Derive the shared encryption key between our identity and a known peer.
 *
 * Uses deriveSharedKey from encrypt.ts (nacl.box.before = X25519 ECDH + HSalsa20).
 * The result is symmetric: getSharedKey(A, peerB) === getSharedKey(B, peerA).
 *
 * @param ourIdentity - Our full identity (needs boxSecretKey).
 * @param peer        - The known peer (needs boxPublicKey as base58).
 * @returns 32-byte shared secret key.
 */
export function getSharedKey(
  ourIdentity: Identity,
  peer: KnownPeer,
): Uint8Array {
  const theirBoxPublicKey = bs58.decode(peer.boxPublicKey);
  return deriveSharedKey(ourIdentity.boxSecretKey, theirBoxPublicKey);
}
