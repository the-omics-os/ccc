import { describe, expect, test } from "vitest";
import bs58 from "bs58";
import { generateIdentity } from "../src/identity.ts";
import { createEnvelope } from "../src/envelope.ts";
import type { SignedEnvelope } from "../src/envelope.ts";
import { sign, verify } from "../src/sign.ts";

describe("sign: sign and verify round-trip", () => {
  test("signed envelope has sig attached", () => {
    const alice = generateIdentity();
    const bob = generateIdentity();
    const env = createEnvelope(alice.peerId, bob.peerId, "hello bob");
    const signed = sign(env, alice.secretKey);

    expect(signed.sig).toBeDefined();
    expect(signed.sig.alg).toBe("ed25519");
    expect(typeof signed.sig.val).toBe("string");
    expect(signed.sig.val.length).toBeGreaterThan(0);
  });

  test("sig.val decodes to 64 bytes", () => {
    const alice = generateIdentity();
    const bob = generateIdentity();
    const env = createEnvelope(alice.peerId, bob.peerId, "hello");
    const signed = sign(env, alice.secretKey);

    const sigBytes = bs58.decode(signed.sig.val);
    expect(sigBytes.length).toBe(64);
  });

  test("verify succeeds on correctly signed envelope", () => {
    const alice = generateIdentity();
    const bob = generateIdentity();
    const env = createEnvelope(alice.peerId, bob.peerId, "hello bob");
    const signed = sign(env, alice.secretKey);
    const result = verify(signed);

    expect(result.ok).toBe(true);
    expect(result.error).toBeUndefined();
    expect(result.errorKind).toBeUndefined();
  });

  test("sign does not mutate original envelope", () => {
    const alice = generateIdentity();
    const bob = generateIdentity();
    const env = createEnvelope(alice.peerId, bob.peerId, "hello");
    const originalSig = env.sig;
    sign(env, alice.secretKey);

    expect(env.sig).toBe(originalSig); // still undefined
  });

  test("sign preserves all original fields", () => {
    const alice = generateIdentity();
    const bob = generateIdentity();
    const env = createEnvelope(alice.peerId, bob.peerId, "my body");
    const signed = sign(env, alice.secretKey);

    expect(signed.v).toBe(env.v);
    expect(signed.id).toBe(env.id);
    expect(signed.from).toBe(env.from);
    expect(signed.to).toBe(env.to);
    expect(signed.ts).toBe(env.ts);
    expect(signed.body).toBe(env.body);
  });
});

describe("sign: tamper detection", () => {
  test("tampered body fails verification", () => {
    const alice = generateIdentity();
    const bob = generateIdentity();
    const env = createEnvelope(alice.peerId, bob.peerId, "original");
    const signed = sign(env, alice.secretKey);

    // Tamper with body
    const tampered: SignedEnvelope = { ...signed, body: "tampered" };
    const result = verify(tampered);

    expect(result.ok).toBe(false);
    expect(result.errorKind).toBe("bad_signature");
  });

  test("tampered from field fails verification", () => {
    const alice = generateIdentity();
    const bob = generateIdentity();
    const mallory = generateIdentity();
    const env = createEnvelope(alice.peerId, bob.peerId, "hello");
    const signed = sign(env, alice.secretKey);

    // Tamper with from (impersonate mallory)
    const tampered: SignedEnvelope = { ...signed, from: mallory.peerId };
    const result = verify(tampered);

    expect(result.ok).toBe(false);
    expect(result.errorKind).toBe("bad_signature");
  });

  test("tampered sig.val fails verification", () => {
    const alice = generateIdentity();
    const bob = generateIdentity();
    const env = createEnvelope(alice.peerId, bob.peerId, "hello");
    const signed = sign(env, alice.secretKey);

    // Tamper with signature bytes (flip a bit)
    const sigBytes = bs58.decode(signed.sig.val);
    sigBytes[0] = sigBytes[0]! ^ 0xff;
    const tampered: SignedEnvelope = {
      ...signed,
      sig: { alg: "ed25519", val: bs58.encode(sigBytes) },
    };
    const result = verify(tampered);

    expect(result.ok).toBe(false);
    expect(result.errorKind).toBe("bad_signature");
  });

  test("tampered ts fails verification", () => {
    const alice = generateIdentity();
    const bob = generateIdentity();
    const env = createEnvelope(alice.peerId, bob.peerId, "hello");
    const signed = sign(env, alice.secretKey);

    const tampered: SignedEnvelope = { ...signed, ts: signed.ts + 1 };
    const result = verify(tampered);

    expect(result.ok).toBe(false);
    expect(result.errorKind).toBe("bad_signature");
  });

  test("tampered id fails verification", () => {
    const alice = generateIdentity();
    const bob = generateIdentity();
    const env = createEnvelope(alice.peerId, bob.peerId, "hello");
    const signed = sign(env, alice.secretKey);

    const tampered: SignedEnvelope = { ...signed, id: "00".repeat(16) };
    const result = verify(tampered);

    expect(result.ok).toBe(false);
    expect(result.errorKind).toBe("bad_signature");
  });
});

describe("sign: wrong key rejection", () => {
  test("envelope signed with key A fails verification against key B", () => {
    const alice = generateIdentity();
    const bob = generateIdentity();
    const mallory = generateIdentity();

    // Create envelope from alice, but sign with mallory's key
    const env = createEnvelope(alice.peerId, bob.peerId, "hello");
    const signed = sign(env, mallory.secretKey);

    // Verify will use publicKey derived from envelope.from (alice's peerId)
    // but the signature was made with mallory's key
    const result = verify(signed);

    expect(result.ok).toBe(false);
    expect(result.errorKind).toBe("bad_signature");
  });
});

describe("sign: error kinds", () => {
  test("missing sig returns missing_sig error kind", () => {
    const alice = generateIdentity();
    const bob = generateIdentity();
    const env = createEnvelope(alice.peerId, bob.peerId, "hello");

    // Force-cast to SignedEnvelope without actually signing
    const result = verify(env as unknown as SignedEnvelope);

    expect(result.ok).toBe(false);
    expect(result.errorKind).toBe("missing_sig");
  });

  test("unsupported alg returns unsupported_alg error kind", () => {
    const alice = generateIdentity();
    const bob = generateIdentity();
    const env = createEnvelope(alice.peerId, bob.peerId, "hello");
    const signed = sign(env, alice.secretKey);

    // Replace alg with unsupported value
    const badAlg: SignedEnvelope = {
      ...signed,
      sig: { alg: "rsa256" as "ed25519", val: signed.sig.val },
    };
    const result = verify(badAlg);

    expect(result.ok).toBe(false);
    expect(result.errorKind).toBe("unsupported_alg");
  });

  test("bad sig encoding returns bad_sig_encoding error kind", () => {
    const alice = generateIdentity();
    const bob = generateIdentity();
    const env = createEnvelope(alice.peerId, bob.peerId, "hello");
    const signed = sign(env, alice.secretKey);

    // Use invalid base58 string (contains 'O' which is not in base58 alphabet)
    const badEnc: SignedEnvelope = {
      ...signed,
      sig: { alg: "ed25519", val: "OOOO0000" },
    };
    const result = verify(badEnc);

    expect(result.ok).toBe(false);
    // Will either fail on decode or on length check
    expect(["bad_sig_encoding", "bad_sig_length"]).toContain(result.errorKind!);
  });

  test("bad sig length returns bad_sig_length error kind", () => {
    const alice = generateIdentity();
    const bob = generateIdentity();
    const env = createEnvelope(alice.peerId, bob.peerId, "hello");
    const signed = sign(env, alice.secretKey);

    // Encode only 32 bytes instead of 64
    const shortSig = bs58.encode(new Uint8Array(32));
    const badLen: SignedEnvelope = {
      ...signed,
      sig: { alg: "ed25519", val: shortSig },
    };
    const result = verify(badLen);

    expect(result.ok).toBe(false);
    expect(result.errorKind).toBe("bad_sig_length");
  });

  test("invalid sender peer ID returns invalid_sender error kind", () => {
    const alice = generateIdentity();
    const bob = generateIdentity();
    const env = createEnvelope(alice.peerId, bob.peerId, "hello");
    const signed = sign(env, alice.secretKey);

    // Replace from with a base58 string that decodes to wrong length
    const badFrom: SignedEnvelope = {
      ...signed,
      from: bs58.encode(new Uint8Array(16)), // 16 bytes, not 32
    };
    const result = verify(badFrom);

    expect(result.ok).toBe(false);
    expect(result.errorKind).toBe("invalid_sender");
  });
});

describe("sign: determinism", () => {
  test("same envelope + same key produces same signature", () => {
    const alice = generateIdentity();
    const bob = generateIdentity();

    // Create a fixed envelope (not using createEnvelope which adds randomness)
    const env = {
      v: 1 as const,
      id: "deadbeef01234567deadbeef01234567",
      from: alice.peerId,
      to: bob.peerId,
      ts: 1700000000000,
      body: "determinism test",
    };

    const signed1 = sign(env, alice.secretKey);
    const signed2 = sign(env, alice.secretKey);

    // ed25519 signing is deterministic (no random nonce)
    expect(signed1.sig.val).toBe(signed2.sig.val);
  });
});
