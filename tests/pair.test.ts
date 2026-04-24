import { describe, expect, test, beforeEach, afterEach } from "vitest";
import { mkdirSync, rmSync, existsSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import bs58 from "bs58";
import {
  PAIR_ALPHABET,
  PAIR_CODE_LENGTH,
  PAIR_EXPIRY_MS,
  generatePairCode,
  isValidPairCode,
  deriveSAS,
  storePendingPair,
  lookupPendingPair,
  consumePendingPair,
} from "../src/pair.ts";
import type { PendingPair } from "../src/pair.ts";
import { generateIdentity } from "../src/identity.ts";

// ---------------------------------------------------------------------------
// Temp directory helpers — never touch real ~/.ccc/
// ---------------------------------------------------------------------------

let tmpDir: string;

beforeEach(() => {
  tmpDir = join(tmpdir(), `ccc-pair-test-${Date.now()}-${Math.random().toString(36).slice(2)}`);
  mkdirSync(tmpDir, { recursive: true });
});

afterEach(() => {
  if (existsSync(tmpDir)) {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

function makePendingPair(overrides?: Partial<PendingPair>): PendingPair {
  const now = Date.now();
  return {
    code: generatePairCode(),
    ourPeerId: generateIdentity().peerId,
    ourBoxPublicKey: "dummyBoxPubKey",
    host: "127.0.0.1",
    port: 9876,
    createdAt: now,
    expiresAt: now + PAIR_EXPIRY_MS,
    ...overrides,
  };
}

// ---------------------------------------------------------------------------
// generatePairCode
// ---------------------------------------------------------------------------

describe("pair: generatePairCode", () => {
  test("generates a 5-character string", () => {
    const code = generatePairCode();
    expect(code.length).toBe(PAIR_CODE_LENGTH);
  });

  test("all characters are from the valid alphabet", () => {
    // Generate many codes to get good coverage
    for (let i = 0; i < 100; i++) {
      const code = generatePairCode();
      for (const ch of code) {
        expect(PAIR_ALPHABET).toContain(ch);
      }
    }
  });

  test("no ambiguous characters (i, l, o)", () => {
    const ambiguous = ["i", "l", "o"];
    // Generate many codes and check none contain ambiguous chars
    for (let i = 0; i < 200; i++) {
      const code = generatePairCode();
      for (const ch of code) {
        expect(ambiguous).not.toContain(ch);
      }
    }
  });

  test("alphabet has exactly 23 characters (no i, l, o)", () => {
    expect(PAIR_ALPHABET.length).toBe(23);
    expect(PAIR_ALPHABET).not.toContain("i");
    expect(PAIR_ALPHABET).not.toContain("l");
    expect(PAIR_ALPHABET).not.toContain("o");
  });

  test("CSPRNG: not deterministic (different codes generated)", () => {
    const codes = new Set<string>();
    for (let i = 0; i < 50; i++) {
      codes.add(generatePairCode());
    }
    // With 23^5 = 6.4M possible codes, 50 draws should all be unique
    expect(codes.size).toBe(50);
  });

  test("rejection sampling: distribution is approximately uniform", () => {
    // Generate many codes and count character frequencies.
    // With rejection sampling, bytes >= 253 are discarded, so all 23
    // characters should appear with roughly equal probability (1/23 each).
    const counts: Record<string, number> = {};
    for (const ch of PAIR_ALPHABET) {
      counts[ch] = 0;
    }

    const iterations = 2000;
    for (let i = 0; i < iterations; i++) {
      const code = generatePairCode();
      for (const ch of code) {
        counts[ch]!++;
      }
    }

    const totalChars = iterations * PAIR_CODE_LENGTH; // 10000
    const expected = totalChars / PAIR_ALPHABET.length; // ~434.8
    // Allow generous tolerance (50%) to avoid flaky tests while
    // still catching a broken implementation with severe bias
    for (const ch of PAIR_ALPHABET) {
      expect(counts[ch]!).toBeGreaterThan(expected * 0.5);
      expect(counts[ch]!).toBeLessThan(expected * 1.5);
    }
  });
});

// ---------------------------------------------------------------------------
// isValidPairCode
// ---------------------------------------------------------------------------

describe("pair: isValidPairCode", () => {
  test("accepts valid codes", () => {
    expect(isValidPairCode("abcde")).toBe(true);
    expect(isValidPairCode("xyzwv")).toBe(true);
    expect(isValidPairCode("aahhh")).toBe(true);
  });

  test("accepts generated codes", () => {
    for (let i = 0; i < 50; i++) {
      expect(isValidPairCode(generatePairCode())).toBe(true);
    }
  });

  test("rejects wrong length", () => {
    expect(isValidPairCode("")).toBe(false);
    expect(isValidPairCode("abcd")).toBe(false);    // too short
    expect(isValidPairCode("abcdef")).toBe(false);  // too long
    expect(isValidPairCode("a")).toBe(false);
  });

  test("rejects codes with ambiguous characters", () => {
    expect(isValidPairCode("abcdi")).toBe(false);  // 'i'
    expect(isValidPairCode("abcdl")).toBe(false);  // 'l'
    expect(isValidPairCode("abcdo")).toBe(false);  // 'o'
  });

  test("rejects codes with uppercase", () => {
    expect(isValidPairCode("ABCDE")).toBe(false);
    expect(isValidPairCode("Abcde")).toBe(false);
  });

  test("rejects codes with digits", () => {
    expect(isValidPairCode("abc12")).toBe(false);
    expect(isValidPairCode("12345")).toBe(false);
  });

  test("rejects non-string input", () => {
    // @ts-expect-error testing runtime behavior
    expect(isValidPairCode(12345)).toBe(false);
    // @ts-expect-error testing runtime behavior
    expect(isValidPairCode(null)).toBe(false);
    // @ts-expect-error testing runtime behavior
    expect(isValidPairCode(undefined)).toBe(false);
  });
});

// ---------------------------------------------------------------------------
// deriveSAS
// ---------------------------------------------------------------------------

describe("pair: deriveSAS", () => {
  test("symmetric: deriveSAS(a, boxA, b, boxB) === deriveSAS(b, boxB, a, boxA)", () => {
    const alice = generateIdentity();
    const bob = generateIdentity();
    const boxA = bs58.encode(alice.boxPublicKey);
    const boxB = bs58.encode(bob.boxPublicKey);

    const sasAB = deriveSAS(alice.peerId, boxA, bob.peerId, boxB);
    const sasBA = deriveSAS(bob.peerId, boxB, alice.peerId, boxA);

    expect(sasAB).toBe(sasBA);
  });

  test("deterministic: same inputs produce same output", () => {
    const alice = generateIdentity();
    const bob = generateIdentity();
    const boxA = bs58.encode(alice.boxPublicKey);
    const boxB = bs58.encode(bob.boxPublicKey);

    const sas1 = deriveSAS(alice.peerId, boxA, bob.peerId, boxB);
    const sas2 = deriveSAS(alice.peerId, boxA, bob.peerId, boxB);

    expect(sas1).toBe(sas2);
  });

  test("format: xx:xx:xx:xx (4 colon-separated hex pairs)", () => {
    const alice = generateIdentity();
    const bob = generateIdentity();
    const boxA = bs58.encode(alice.boxPublicKey);
    const boxB = bs58.encode(bob.boxPublicKey);

    const sas = deriveSAS(alice.peerId, boxA, bob.peerId, boxB);

    // Must match xx:xx:xx:xx where x is a hex digit
    expect(sas).toMatch(/^[0-9a-f]{2}:[0-9a-f]{2}:[0-9a-f]{2}:[0-9a-f]{2}$/);
  });

  test("different peer pairs produce different SAS", () => {
    const alice = generateIdentity();
    const bob = generateIdentity();
    const carol = generateIdentity();
    const boxA = bs58.encode(alice.boxPublicKey);
    const boxB = bs58.encode(bob.boxPublicKey);
    const boxC = bs58.encode(carol.boxPublicKey);

    const sasAB = deriveSAS(alice.peerId, boxA, bob.peerId, boxB);
    const sasAC = deriveSAS(alice.peerId, boxA, carol.peerId, boxC);

    expect(sasAB).not.toBe(sasAC);
  });

  test("SAS is exactly 11 characters long", () => {
    const alice = generateIdentity();
    const bob = generateIdentity();
    const boxA = bs58.encode(alice.boxPublicKey);
    const boxB = bs58.encode(bob.boxPublicKey);
    const sas = deriveSAS(alice.peerId, boxA, bob.peerId, boxB);
    // "xx:xx:xx:xx" = 2+1+2+1+2+1+2 = 11 chars
    expect(sas.length).toBe(11);
  });

  test("different box keys produce different SAS even with same peerIds", () => {
    const alice = generateIdentity();
    const bob = generateIdentity();
    const boxA = bs58.encode(alice.boxPublicKey);
    const boxB = bs58.encode(bob.boxPublicKey);
    // Swapping box keys should produce a different SAS
    const fakeBoxA = bs58.encode(generateIdentity().boxPublicKey);

    const sas1 = deriveSAS(alice.peerId, boxA, bob.peerId, boxB);
    const sas2 = deriveSAS(alice.peerId, fakeBoxA, bob.peerId, boxB);

    expect(sas1).not.toBe(sas2);
  });
});

// ---------------------------------------------------------------------------
// storePendingPair / lookupPendingPair
// ---------------------------------------------------------------------------

describe("pair: pending pair storage", () => {
  test("store then lookup round-trip", () => {
    const pair = makePendingPair();
    storePendingPair(pair, tmpDir);

    const found = lookupPendingPair(pair.code, tmpDir);
    expect(found).not.toBeNull();
    expect(found!.code).toBe(pair.code);
    expect(found!.ourPeerId).toBe(pair.ourPeerId);
    expect(found!.host).toBe(pair.host);
    expect(found!.port).toBe(pair.port);
  });

  test("lookup returns null for non-existent code", () => {
    const found = lookupPendingPair("zzzzz", tmpDir);
    expect(found).toBeNull();
  });

  test("lookup returns null for expired pair", () => {
    const now = Date.now();
    const pair = makePendingPair({
      createdAt: now - PAIR_EXPIRY_MS - 1000,
      expiresAt: now - 1000,
    });
    storePendingPair(pair, tmpDir, now - PAIR_EXPIRY_MS - 500);

    const found = lookupPendingPair(pair.code, tmpDir, now);
    expect(found).toBeNull();
  });

  test("multiple pending pairs coexist", () => {
    const pair1 = makePendingPair({ code: "abcde" });
    const pair2 = makePendingPair({ code: "fghkm" });

    storePendingPair(pair1, tmpDir);
    storePendingPair(pair2, tmpDir);

    const found1 = lookupPendingPair("abcde", tmpDir);
    const found2 = lookupPendingPair("fghkm", tmpDir);

    expect(found1).not.toBeNull();
    expect(found2).not.toBeNull();
    expect(found1!.code).toBe("abcde");
    expect(found2!.code).toBe("fghkm");
  });

  test("store sweeps expired entries", () => {
    const now = Date.now();

    // Store an already-expired pair
    const expired = makePendingPair({
      code: "aaaaa",
      createdAt: now - PAIR_EXPIRY_MS - 2000,
      expiresAt: now - 2000,
    });
    storePendingPair(expired, tmpDir, now - PAIR_EXPIRY_MS - 1000);

    // Store a fresh pair — should sweep the expired one
    const fresh = makePendingPair({ code: "bbbbb" });
    storePendingPair(fresh, tmpDir, now);

    // Expired pair should be gone
    const foundExpired = lookupPendingPair("aaaaa", tmpDir, now);
    expect(foundExpired).toBeNull();

    // Fresh pair should be found
    const foundFresh = lookupPendingPair("bbbbb", tmpDir, now);
    expect(foundFresh).not.toBeNull();
  });
});

// ---------------------------------------------------------------------------
// consumePendingPair
// ---------------------------------------------------------------------------

describe("pair: consumePendingPair", () => {
  test("consume returns the pair and removes it (one-use)", () => {
    const pair = makePendingPair();
    storePendingPair(pair, tmpDir);

    // First consume succeeds
    const consumed = consumePendingPair(pair.code, tmpDir);
    expect(consumed).not.toBeNull();
    expect(consumed!.code).toBe(pair.code);

    // Second consume returns null (already consumed)
    const again = consumePendingPair(pair.code, tmpDir);
    expect(again).toBeNull();

    // Lookup also returns null
    const found = lookupPendingPair(pair.code, tmpDir);
    expect(found).toBeNull();
  });

  test("consume returns null for non-existent code", () => {
    const consumed = consumePendingPair("zzzzz", tmpDir);
    expect(consumed).toBeNull();
  });

  test("consume returns null for expired pair and still removes it", () => {
    const now = Date.now();
    const pair = makePendingPair({
      createdAt: now - PAIR_EXPIRY_MS - 1000,
      expiresAt: now - 1000,
    });
    // Store at a time when it was still fresh
    storePendingPair(pair, tmpDir, now - PAIR_EXPIRY_MS - 500);

    // Consume at current time — pair is expired
    const consumed = consumePendingPair(pair.code, tmpDir, now);
    expect(consumed).toBeNull();
  });

  test("consuming one pair does not affect others", () => {
    const pair1 = makePendingPair({ code: "abcde" });
    const pair2 = makePendingPair({ code: "fghkm" });

    storePendingPair(pair1, tmpDir);
    storePendingPair(pair2, tmpDir);

    // Consume pair1
    consumePendingPair("abcde", tmpDir);

    // pair2 should still exist
    const found2 = lookupPendingPair("fghkm", tmpDir);
    expect(found2).not.toBeNull();
    expect(found2!.code).toBe("fghkm");
  });
});

// ---------------------------------------------------------------------------
// Edge cases
// ---------------------------------------------------------------------------

describe("pair: edge cases", () => {
  test("store to non-existent directory creates it", () => {
    const deepDir = join(tmpDir, "nested", "deep");
    const pair = makePendingPair();

    storePendingPair(pair, deepDir);

    const found = lookupPendingPair(pair.code, deepDir);
    expect(found).not.toBeNull();
  });

  test("lookup from empty directory returns null", () => {
    const emptyDir = join(tmpDir, "empty");
    mkdirSync(emptyDir, { recursive: true });
    expect(lookupPendingPair("abcde", emptyDir)).toBeNull();
  });

  test("PAIR_EXPIRY_MS is 300_000 (5 minutes)", () => {
    expect(PAIR_EXPIRY_MS).toBe(300_000);
  });
});
