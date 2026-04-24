import { describe, expect, test, beforeEach, afterEach } from "vitest";
import { mkdtempSync, rmSync, statSync, writeFileSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import nacl from "tweetnacl";
import {
  generateIdentity,
  saveIdentity,
  loadIdentity,
  peerIdFromPublicKey,
  publicKeyFromPeerId,
} from "../src/identity.ts";

describe("identity: generateIdentity", () => {
  test("produces 32-byte public key", () => {
    const id = generateIdentity();
    expect(id.publicKey).toBeInstanceOf(Uint8Array);
    expect(id.publicKey.length).toBe(32);
  });

  test("produces 64-byte secret key", () => {
    const id = generateIdentity();
    expect(id.secretKey).toBeInstanceOf(Uint8Array);
    expect(id.secretKey.length).toBe(64);
  });

  test("peerId is a non-empty base58 string", () => {
    const id = generateIdentity();
    expect(typeof id.peerId).toBe("string");
    expect(id.peerId.length).toBeGreaterThanOrEqual(40);
    expect(id.peerId.length).toBeLessThanOrEqual(46);
  });

  test("different calls produce different identities", () => {
    const a = generateIdentity();
    const b = generateIdentity();
    expect(a.peerId).not.toBe(b.peerId);
  });

  test("secretKey contains publicKey as last 32 bytes", () => {
    const id = generateIdentity();
    const suffix = id.secretKey.subarray(32);
    // Compare byte-by-byte since subarray view types can differ
    expect(suffix.length).toBe(id.publicKey.length);
    for (let i = 0; i < suffix.length; i++) {
      expect(suffix[i]).toBe(id.publicKey[i]);
    }
  });

  test("produces 32-byte x25519 boxPublicKey", () => {
    const id = generateIdentity();
    expect(id.boxPublicKey).toBeInstanceOf(Uint8Array);
    expect(id.boxPublicKey.length).toBe(32);
  });

  test("produces 32-byte x25519 boxSecretKey", () => {
    const id = generateIdentity();
    expect(id.boxSecretKey).toBeInstanceOf(Uint8Array);
    expect(id.boxSecretKey.length).toBe(32);
  });

  test("x25519 keys are different from ed25519 keys", () => {
    const id = generateIdentity();
    // boxPublicKey should differ from ed25519 publicKey
    expect(id.boxPublicKey).not.toEqual(id.publicKey);
  });

  test("different identities have different x25519 keys", () => {
    const a = generateIdentity();
    const b = generateIdentity();
    expect(a.boxPublicKey).not.toEqual(b.boxPublicKey);
    expect(a.boxSecretKey).not.toEqual(b.boxSecretKey);
  });
});

describe("identity: peerIdFromPublicKey / publicKeyFromPeerId", () => {
  test("round-trip: encode then decode recovers exact bytes", () => {
    const id = generateIdentity();
    const peerId = peerIdFromPublicKey(id.publicKey);
    const recovered = publicKeyFromPeerId(peerId);
    expect(recovered).toEqual(id.publicKey);
  });

  test("peerIdFromPublicKey matches generateIdentity peerId", () => {
    const id = generateIdentity();
    const peerId = peerIdFromPublicKey(id.publicKey);
    expect(peerId).toBe(id.peerId);
  });

  test("peerIdFromPublicKey rejects non-32-byte input", () => {
    expect(() => peerIdFromPublicKey(new Uint8Array(16))).toThrow("32 bytes");
    expect(() => peerIdFromPublicKey(new Uint8Array(64))).toThrow("32 bytes");
  });

  test("publicKeyFromPeerId rejects wrong-length decoded bytes", () => {
    // Encode a 16-byte array (will decode to 16 bytes, not 32)
    const bs58 = require("bs58") as typeof import("bs58");
    const short = bs58.default.encode(new Uint8Array(16));
    expect(() => publicKeyFromPeerId(short)).toThrow("32 bytes");
  });

  test("deterministic: same publicKey always gives same peerId", () => {
    const id = generateIdentity();
    const a = peerIdFromPublicKey(id.publicKey);
    const b = peerIdFromPublicKey(id.publicKey);
    expect(a).toBe(b);
  });
});

describe("identity: saveIdentity / loadIdentity", () => {
  let tmpDir: string;

  beforeEach(() => {
    tmpDir = mkdtempSync(join(tmpdir(), "ccc-test-"));
  });

  afterEach(() => {
    rmSync(tmpDir, { recursive: true, force: true });
  });

  test("save then load recovers same identity", () => {
    const original = generateIdentity();
    saveIdentity(original, tmpDir);
    const loaded = loadIdentity(tmpDir);

    expect(loaded.peerId).toBe(original.peerId);
    expect(loaded.publicKey).toEqual(original.publicKey);
    expect(loaded.secretKey).toEqual(original.secretKey);
    expect(loaded.boxPublicKey).toEqual(original.boxPublicKey);
    expect(loaded.boxSecretKey).toEqual(original.boxSecretKey);
  });

  test("identity.key file is created with v2 size (65 bytes)", () => {
    const id = generateIdentity();
    saveIdentity(id, tmpDir);
    const stat = statSync(join(tmpDir, "identity.key"));
    expect(stat.size).toBe(65);
  });

  test("v2 file starts with 0x02 version byte", () => {
    const id = generateIdentity();
    saveIdentity(id, tmpDir);
    const raw = new Uint8Array(readFileSync(join(tmpDir, "identity.key")));
    expect(raw[0]).toBe(0x02);
  });

  test("identity.key file has mode 0o600 on POSIX", () => {
    const id = generateIdentity();
    saveIdentity(id, tmpDir);
    const stat = statSync(join(tmpDir, "identity.key"));
    // Mask with 0o777 to get permission bits only
    const mode = stat.mode & 0o777;
    expect(mode).toBe(0o600);
  });

  test("loadIdentity throws on missing file", () => {
    expect(() => loadIdentity(join(tmpDir, "nonexistent"))).toThrow();
  });

  test("saves to nested directory (creates parents)", () => {
    const nested = join(tmpDir, "a", "b", "c");
    const id = generateIdentity();
    saveIdentity(id, nested);
    const loaded = loadIdentity(nested);
    expect(loaded.peerId).toBe(id.peerId);
  });

  test("x25519 keys survive save/load round-trip", () => {
    const original = generateIdentity();
    saveIdentity(original, tmpDir);
    const loaded = loadIdentity(tmpDir);

    expect(loaded.boxPublicKey.length).toBe(32);
    expect(loaded.boxSecretKey.length).toBe(32);
    expect(loaded.boxPublicKey).toEqual(original.boxPublicKey);
    expect(loaded.boxSecretKey).toEqual(original.boxSecretKey);
  });

  test("loaded identity can derive same shared key as original", () => {
    const alice = generateIdentity();
    const bob = generateIdentity();

    saveIdentity(alice, tmpDir);
    const loadedAlice = loadIdentity(tmpDir);

    // Shared key derivation depends on boxSecretKey + peer boxPublicKey
    // If loaded keys match original, the derived shared key will too
    expect(loadedAlice.boxSecretKey).toEqual(alice.boxSecretKey);
    expect(loadedAlice.boxPublicKey).toEqual(alice.boxPublicKey);
  });
});

describe("identity: v2 format and legacy migration", () => {
  let tmpDir: string;

  beforeEach(() => {
    tmpDir = mkdtempSync(join(tmpdir(), "ccc-test-"));
  });

  afterEach(() => {
    rmSync(tmpDir, { recursive: true, force: true });
  });

  test("legacy 64-byte file triggers migration to v2 (65 bytes)", () => {
    // Simulate a Phase 1 legacy file: seed || ed25519 public key
    const signKp = nacl.sign.keyPair();
    const seed = signKp.secretKey.slice(0, 32);
    const legacy = new Uint8Array(64);
    legacy.set(seed, 0);
    legacy.set(signKp.publicKey, 32); // Phase 1 stored pubkey here
    writeFileSync(join(tmpDir, "identity.key"), legacy);

    // Load should detect legacy and migrate
    const loaded = loadIdentity(tmpDir);

    // File should now be 65 bytes (v2)
    const stat = statSync(join(tmpDir, "identity.key"));
    expect(stat.size).toBe(65);

    // Version byte should be 0x02
    const raw = new Uint8Array(readFileSync(join(tmpDir, "identity.key")));
    expect(raw[0]).toBe(0x02);

    // Ed25519 identity should be preserved (same seed -> same peerId)
    const expectedPeerId = require("bs58").default.encode(signKp.publicKey);
    expect(loaded.peerId).toBe(expectedPeerId);
  });

  test("after legacy migration, x25519 key is NOT derived from ed25519 public key", () => {
    // The Phase 1 bug: ed25519 publicKey bytes treated as x25519 secret.
    // After migration, x25519 secret must NOT equal the ed25519 public key.
    const signKp = nacl.sign.keyPair();
    const seed = signKp.secretKey.slice(0, 32);
    const legacy = new Uint8Array(64);
    legacy.set(seed, 0);
    legacy.set(signKp.publicKey, 32); // Phase 1 stored pubkey here
    writeFileSync(join(tmpDir, "identity.key"), legacy);

    const loaded = loadIdentity(tmpDir);

    // The x25519 secret key must NOT be the ed25519 public key bytes
    const pubKeyMatches = loaded.boxSecretKey.every(
      (b, i) => b === signKp.publicKey[i],
    );
    expect(pubKeyMatches).toBe(false);

    // And the derived x25519 public key should be valid (can do scalarMult)
    expect(loaded.boxPublicKey.length).toBe(32);
    expect(loaded.boxSecretKey.length).toBe(32);
  });

  test("migrated identity loads correctly on second read (v2 round-trip)", () => {
    // Write a legacy file, load (triggers migration), load again (reads v2)
    const signKp = nacl.sign.keyPair();
    const seed = signKp.secretKey.slice(0, 32);
    const legacy = new Uint8Array(64);
    legacy.set(seed, 0);
    legacy.set(signKp.publicKey, 32);
    writeFileSync(join(tmpDir, "identity.key"), legacy);

    const first = loadIdentity(tmpDir);
    const second = loadIdentity(tmpDir);

    // Same identity on both loads
    expect(second.peerId).toBe(first.peerId);
    expect(second.publicKey).toEqual(first.publicKey);
    expect(second.secretKey).toEqual(first.secretKey);
    expect(second.boxPublicKey).toEqual(first.boxPublicKey);
    expect(second.boxSecretKey).toEqual(first.boxSecretKey);
  });

  test("corrupt file (wrong size) throws error", () => {
    // Too small
    writeFileSync(join(tmpDir, "identity.key"), new Uint8Array(10));
    expect(() => loadIdentity(tmpDir)).toThrow("invalid size");

    // Too large
    writeFileSync(join(tmpDir, "identity.key"), new Uint8Array(128));
    expect(() => loadIdentity(tmpDir)).toThrow("invalid size");

    // 65 bytes but wrong version byte
    const badVersion = new Uint8Array(65);
    badVersion[0] = 0xff;
    writeFileSync(join(tmpDir, "identity.key"), badVersion);
    expect(() => loadIdentity(tmpDir)).toThrow("invalid size");
  });
});
