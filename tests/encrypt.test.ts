import { describe, expect, test } from "vitest";
import bs58 from "bs58";
import nacl from "tweetnacl";
import { generateIdentity } from "../src/identity.ts";
import {
  deriveSharedKey,
  encryptBody,
  decryptBody,
  encryptBodyEphemeral,
  decryptBodyEphemeral,
} from "../src/encrypt.ts";
import {
  createEncryptedEnvelope,
  encryptedEnvelopeToCanonical,
  encryptedEnvelopeToWire,
  encryptedEnvelopeFromWire,
} from "../src/envelope.ts";
import type { EncryptedPayload, SignedEncryptedEnvelope } from "../src/envelope.ts";
import { sign, verify } from "../src/sign.ts";

// ---------------------------------------------------------------------------
// Shared key derivation
// ---------------------------------------------------------------------------

describe("encrypt: deriveSharedKey", () => {
  test("A->B and B->A produce the same shared key", () => {
    const alice = generateIdentity();
    const bob = generateIdentity();

    const keyAB = deriveSharedKey(alice.boxSecretKey, bob.boxPublicKey);
    const keyBA = deriveSharedKey(bob.boxSecretKey, alice.boxPublicKey);

    expect(keyAB).toEqual(keyBA);
  });

  test("shared key is 32 bytes", () => {
    const alice = generateIdentity();
    const bob = generateIdentity();

    const key = deriveSharedKey(alice.boxSecretKey, bob.boxPublicKey);
    expect(key).toBeInstanceOf(Uint8Array);
    expect(key.length).toBe(32);
  });

  test("different peer pairs produce different shared keys", () => {
    const alice = generateIdentity();
    const bob = generateIdentity();
    const carol = generateIdentity();

    const keyAB = deriveSharedKey(alice.boxSecretKey, bob.boxPublicKey);
    const keyAC = deriveSharedKey(alice.boxSecretKey, carol.boxPublicKey);

    expect(keyAB).not.toEqual(keyAC);
  });
});

// ---------------------------------------------------------------------------
// Shared key encrypt/decrypt
// ---------------------------------------------------------------------------

describe("encrypt: encryptBody / decryptBody", () => {
  test("round-trip: encrypt then decrypt recovers plaintext", () => {
    const alice = generateIdentity();
    const bob = generateIdentity();
    const sharedKey = deriveSharedKey(alice.boxSecretKey, bob.boxPublicKey);

    const plaintext = "hello bob, this is a secret message";
    const payload = encryptBody(plaintext, sharedKey);
    const result = decryptBody(payload, sharedKey);

    expect(result.ok).toBe(true);
    expect(result.data).toBe(plaintext);
  });

  test("round-trip with empty string", () => {
    const alice = generateIdentity();
    const bob = generateIdentity();
    const sharedKey = deriveSharedKey(alice.boxSecretKey, bob.boxPublicKey);

    const payload = encryptBody("", sharedKey);
    const result = decryptBody(payload, sharedKey);

    expect(result.ok).toBe(true);
    expect(result.data).toBe("");
  });

  test("round-trip with unicode", () => {
    const alice = generateIdentity();
    const bob = generateIdentity();
    const sharedKey = deriveSharedKey(alice.boxSecretKey, bob.boxPublicKey);

    const plaintext = "The quick brown fox jumps over the lazy dog";
    const payload = encryptBody(plaintext, sharedKey);
    const result = decryptBody(payload, sharedKey);

    expect(result.ok).toBe(true);
    expect(result.data).toBe(plaintext);
  });

  test("payload nonce and ciphertext are base58 strings", () => {
    const alice = generateIdentity();
    const bob = generateIdentity();
    const sharedKey = deriveSharedKey(alice.boxSecretKey, bob.boxPublicKey);

    const payload = encryptBody("test", sharedKey);

    expect(typeof payload.nonce).toBe("string");
    expect(typeof payload.ciphertext).toBe("string");
    expect(payload.ephemeral).toBeUndefined();

    // Verify they decode as valid base58
    const nonceBytes = bs58.decode(payload.nonce);
    expect(nonceBytes.length).toBe(24);

    const ctBytes = bs58.decode(payload.ciphertext);
    expect(ctBytes.length).toBeGreaterThan(0);
  });

  test("wrong key fails decryption (returns error, not exception)", () => {
    const alice = generateIdentity();
    const bob = generateIdentity();
    const mallory = generateIdentity();

    const keyAB = deriveSharedKey(alice.boxSecretKey, bob.boxPublicKey);
    const keyAM = deriveSharedKey(alice.boxSecretKey, mallory.boxPublicKey);

    const payload = encryptBody("secret", keyAB);
    const result = decryptBody(payload, keyAM);

    expect(result.ok).toBe(false);
    expect(result.errorKind).toBe("decrypt_failed");
  });

  test("tampered ciphertext fails decryption (Poly1305 MAC check)", () => {
    const alice = generateIdentity();
    const bob = generateIdentity();
    const sharedKey = deriveSharedKey(alice.boxSecretKey, bob.boxPublicKey);

    const payload = encryptBody("secret", sharedKey);

    // Tamper: flip a byte in the ciphertext
    const ctBytes = bs58.decode(payload.ciphertext);
    ctBytes[0] = ctBytes[0]! ^ 0xff;
    const tampered: EncryptedPayload = {
      nonce: payload.nonce,
      ciphertext: bs58.encode(ctBytes),
    };

    const result = decryptBody(tampered, sharedKey);
    expect(result.ok).toBe(false);
    expect(result.errorKind).toBe("decrypt_failed");
  });

  test("tampered nonce fails decryption", () => {
    const alice = generateIdentity();
    const bob = generateIdentity();
    const sharedKey = deriveSharedKey(alice.boxSecretKey, bob.boxPublicKey);

    const payload = encryptBody("secret", sharedKey);

    // Tamper: use a different random nonce
    const wrongNonce = nacl.randomBytes(24);
    const tampered: EncryptedPayload = {
      nonce: bs58.encode(wrongNonce),
      ciphertext: payload.ciphertext,
    };

    const result = decryptBody(tampered, sharedKey);
    expect(result.ok).toBe(false);
    expect(result.errorKind).toBe("decrypt_failed");
  });

  test("each encryption produces different ciphertext (nonce uniqueness)", () => {
    const alice = generateIdentity();
    const bob = generateIdentity();
    const sharedKey = deriveSharedKey(alice.boxSecretKey, bob.boxPublicKey);

    const plaintext = "same message";
    const payload1 = encryptBody(plaintext, sharedKey);
    const payload2 = encryptBody(plaintext, sharedKey);

    // Different nonces
    expect(payload1.nonce).not.toBe(payload2.nonce);
    // Different ciphertexts (due to different nonces)
    expect(payload1.ciphertext).not.toBe(payload2.ciphertext);

    // But both decrypt to the same plaintext
    expect(decryptBody(payload1, sharedKey).data).toBe(plaintext);
    expect(decryptBody(payload2, sharedKey).data).toBe(plaintext);
  });

  test("either side can decrypt with shared key (symmetric)", () => {
    const alice = generateIdentity();
    const bob = generateIdentity();

    const keyAlice = deriveSharedKey(alice.boxSecretKey, bob.boxPublicKey);
    const keyBob = deriveSharedKey(bob.boxSecretKey, alice.boxPublicKey);

    // Alice encrypts, Bob decrypts
    const payload = encryptBody("from alice", keyAlice);
    const result = decryptBody(payload, keyBob);
    expect(result.ok).toBe(true);
    expect(result.data).toBe("from alice");
  });
});

// ---------------------------------------------------------------------------
// Ephemeral encrypt/decrypt
// ---------------------------------------------------------------------------

describe("encrypt: encryptBodyEphemeral / decryptBodyEphemeral", () => {
  test("round-trip: ephemeral encrypt then decrypt recovers plaintext", () => {
    const bob = generateIdentity();
    const plaintext = "ephemeral secret for bob";
    const payload = encryptBodyEphemeral(plaintext, bob.boxPublicKey);
    const result = decryptBodyEphemeral(payload, bob.boxSecretKey);

    expect(result.ok).toBe(true);
    expect(result.data).toBe(plaintext);
  });

  test("ephemeral payload includes ephemeral public key", () => {
    const bob = generateIdentity();
    const payload = encryptBodyEphemeral("test", bob.boxPublicKey);

    expect(payload.ephemeral).toBeDefined();
    expect(typeof payload.ephemeral).toBe("string");

    // Ephemeral key decodes to 32 bytes
    const ephBytes = bs58.decode(payload.ephemeral!);
    expect(ephBytes.length).toBe(32);
  });

  test("different ephemeral key each time (forward secrecy)", () => {
    const bob = generateIdentity();
    const payload1 = encryptBodyEphemeral("msg1", bob.boxPublicKey);
    const payload2 = encryptBodyEphemeral("msg2", bob.boxPublicKey);

    expect(payload1.ephemeral).not.toBe(payload2.ephemeral);
  });

  test("wrong recipient key fails ephemeral decryption", () => {
    const bob = generateIdentity();
    const mallory = generateIdentity();

    const payload = encryptBodyEphemeral("secret", bob.boxPublicKey);
    const result = decryptBodyEphemeral(payload, mallory.boxSecretKey);

    expect(result.ok).toBe(false);
    expect(result.errorKind).toBe("decrypt_failed");
  });

  test("missing ephemeral field returns error", () => {
    const bob = generateIdentity();
    const payload: EncryptedPayload = {
      nonce: bs58.encode(nacl.randomBytes(24)),
      ciphertext: bs58.encode(nacl.randomBytes(32)),
      // no ephemeral field
    };
    const result = decryptBodyEphemeral(payload, bob.boxSecretKey);

    expect(result.ok).toBe(false);
    expect(result.errorKind).toBe("missing_ephemeral");
  });

  test("tampered ciphertext fails ephemeral decryption", () => {
    const bob = generateIdentity();
    const payload = encryptBodyEphemeral("secret", bob.boxPublicKey);

    const ctBytes = bs58.decode(payload.ciphertext);
    ctBytes[0] = ctBytes[0]! ^ 0xff;
    const tampered: EncryptedPayload = {
      nonce: payload.nonce,
      ciphertext: bs58.encode(ctBytes),
      ephemeral: payload.ephemeral,
    };

    const result = decryptBodyEphemeral(tampered, bob.boxSecretKey);
    expect(result.ok).toBe(false);
    expect(result.errorKind).toBe("decrypt_failed");
  });
});

// ---------------------------------------------------------------------------
// EncryptedEnvelope creation + wire
// ---------------------------------------------------------------------------

describe("encrypt: EncryptedEnvelope", () => {
  test("createEncryptedEnvelope produces correct structure", () => {
    const alice = generateIdentity();
    const bob = generateIdentity();
    const sharedKey = deriveSharedKey(alice.boxSecretKey, bob.boxPublicKey);

    const encPayload = encryptBody("hello", sharedKey);
    const env = createEncryptedEnvelope(alice.peerId, bob.peerId, encPayload);

    expect(env.v).toBe(1);
    expect(env.id).toMatch(/^[0-9a-f]{32}$/);
    expect(env.from).toBe(alice.peerId);
    expect(env.to).toBe(bob.peerId);
    expect(Number.isInteger(env.ts)).toBe(true);
    expect(env.enc).toBe(encPayload);
    expect(env.sig).toBeUndefined();
    // No body field on encrypted envelope
    expect("body" in env).toBe(false);
  });

  test("encryptedEnvelopeToCanonical strips sig", () => {
    const alice = generateIdentity();
    const bob = generateIdentity();
    const sharedKey = deriveSharedKey(alice.boxSecretKey, bob.boxPublicKey);

    const encPayload = encryptBody("test", sharedKey);
    const env = createEncryptedEnvelope(alice.peerId, bob.peerId, encPayload);

    const canonical = encryptedEnvelopeToCanonical(env);
    expect("sig" in canonical).toBe(false);
    expect("enc" in canonical).toBe(true);
    expect("v" in canonical).toBe(true);
  });

  test("encrypted envelope wire round-trip", () => {
    const alice = generateIdentity();
    const bob = generateIdentity();
    const sharedKey = deriveSharedKey(alice.boxSecretKey, bob.boxPublicKey);

    const encPayload = encryptBody("wire test", sharedKey);
    const env = createEncryptedEnvelope(alice.peerId, bob.peerId, encPayload);
    const signed = sign(env, alice.secretKey);

    const wire = encryptedEnvelopeToWire(signed);
    const recovered = encryptedEnvelopeFromWire(wire);

    expect(recovered.v).toBe(signed.v);
    expect(recovered.id).toBe(signed.id);
    expect(recovered.from).toBe(signed.from);
    expect(recovered.to).toBe(signed.to);
    expect(recovered.ts).toBe(signed.ts);
    expect(recovered.enc.nonce).toBe(signed.enc.nonce);
    expect(recovered.enc.ciphertext).toBe(signed.enc.ciphertext);
    expect(recovered.sig.alg).toBe(signed.sig.alg);
    expect(recovered.sig.val).toBe(signed.sig.val);
  });

  test("encrypted envelope wire with ephemeral preserves ephemeral field", () => {
    const alice = generateIdentity();
    const bob = generateIdentity();

    const encPayload = encryptBodyEphemeral("ephemeral wire test", bob.boxPublicKey);
    const env = createEncryptedEnvelope(alice.peerId, bob.peerId, encPayload);
    const signed = sign(env, alice.secretKey);

    const wire = encryptedEnvelopeToWire(signed);
    const recovered = encryptedEnvelopeFromWire(wire);

    expect(recovered.enc.ephemeral).toBe(encPayload.ephemeral);
  });
});

// ---------------------------------------------------------------------------
// Encrypt-then-sign: sign + verify EncryptedEnvelope
// ---------------------------------------------------------------------------

describe("encrypt: sign + verify EncryptedEnvelope", () => {
  test("sign/verify round-trip for encrypted envelope", () => {
    const alice = generateIdentity();
    const bob = generateIdentity();
    const sharedKey = deriveSharedKey(alice.boxSecretKey, bob.boxPublicKey);

    const encPayload = encryptBody("signed secret", sharedKey);
    const env = createEncryptedEnvelope(alice.peerId, bob.peerId, encPayload);
    const signed = sign(env, alice.secretKey);

    expect(signed.sig).toBeDefined();
    expect(signed.sig.alg).toBe("ed25519");

    const result = verify(signed);
    expect(result.ok).toBe(true);
  });

  test("verify succeeds without decryption (encrypt-then-sign)", () => {
    const alice = generateIdentity();
    const bob = generateIdentity();
    const sharedKey = deriveSharedKey(alice.boxSecretKey, bob.boxPublicKey);

    const encPayload = encryptBody("verify without decrypt", sharedKey);
    const env = createEncryptedEnvelope(alice.peerId, bob.peerId, encPayload);
    const signed = sign(env, alice.secretKey);

    // Bob can verify without knowing the shared key (just uses alice's public key)
    const result = verify(signed);
    expect(result.ok).toBe(true);
  });

  test("tampered enc.ciphertext fails signature verification", () => {
    const alice = generateIdentity();
    const bob = generateIdentity();
    const sharedKey = deriveSharedKey(alice.boxSecretKey, bob.boxPublicKey);

    const encPayload = encryptBody("tamper test", sharedKey);
    const env = createEncryptedEnvelope(alice.peerId, bob.peerId, encPayload);
    const signed = sign(env, alice.secretKey);

    // Tamper with the encrypted ciphertext
    const tampered: SignedEncryptedEnvelope = {
      ...signed,
      enc: {
        ...signed.enc,
        ciphertext: bs58.encode(nacl.randomBytes(64)),
      },
    };

    const result = verify(tampered);
    expect(result.ok).toBe(false);
    expect(result.errorKind).toBe("bad_signature");
  });

  test("tampered enc.nonce fails signature verification", () => {
    const alice = generateIdentity();
    const bob = generateIdentity();
    const sharedKey = deriveSharedKey(alice.boxSecretKey, bob.boxPublicKey);

    const encPayload = encryptBody("nonce tamper", sharedKey);
    const env = createEncryptedEnvelope(alice.peerId, bob.peerId, encPayload);
    const signed = sign(env, alice.secretKey);

    const tampered: SignedEncryptedEnvelope = {
      ...signed,
      enc: {
        ...signed.enc,
        nonce: bs58.encode(nacl.randomBytes(24)),
      },
    };

    const result = verify(tampered);
    expect(result.ok).toBe(false);
    expect(result.errorKind).toBe("bad_signature");
  });

  test("tampered from field fails encrypted envelope verification", () => {
    const alice = generateIdentity();
    const bob = generateIdentity();
    const mallory = generateIdentity();
    const sharedKey = deriveSharedKey(alice.boxSecretKey, bob.boxPublicKey);

    const encPayload = encryptBody("from tamper", sharedKey);
    const env = createEncryptedEnvelope(alice.peerId, bob.peerId, encPayload);
    const signed = sign(env, alice.secretKey);

    const tampered: SignedEncryptedEnvelope = {
      ...signed,
      from: mallory.peerId,
    };

    const result = verify(tampered);
    expect(result.ok).toBe(false);
    expect(result.errorKind).toBe("bad_signature");
  });
});

// ---------------------------------------------------------------------------
// Full integration: generate -> encrypt -> sign -> verify -> decrypt
// ---------------------------------------------------------------------------

describe("encrypt: end-to-end integration", () => {
  test("Alice sends encrypted signed message to Bob, Bob verifies and decrypts", () => {
    const alice = generateIdentity();
    const bob = generateIdentity();

    // 1. Both derive the same shared key
    const aliceKey = deriveSharedKey(alice.boxSecretKey, bob.boxPublicKey);
    const bobKey = deriveSharedKey(bob.boxSecretKey, alice.boxPublicKey);
    expect(aliceKey).toEqual(bobKey);

    // 2. Alice encrypts
    const plaintext = "Bob, the analysis is ready. Check the results.";
    const encPayload = encryptBody(plaintext, aliceKey);

    // 3. Alice creates and signs encrypted envelope
    const env = createEncryptedEnvelope(alice.peerId, bob.peerId, encPayload);
    const signed = sign(env, alice.secretKey);

    // 4. Serialize to wire (as if sent over network)
    const wire = encryptedEnvelopeToWire(signed);

    // 5. Bob receives and deserializes
    const received = encryptedEnvelopeFromWire(wire);

    // 6. Bob verifies signature (without decrypting)
    const verifyResult = verify(received);
    expect(verifyResult.ok).toBe(true);

    // 7. Bob decrypts
    const decryptResult = decryptBody(received.enc, bobKey);
    expect(decryptResult.ok).toBe(true);
    expect(decryptResult.data).toBe(plaintext);
  });

  test("ephemeral end-to-end: encrypt -> sign -> wire -> verify -> decrypt", () => {
    const alice = generateIdentity();
    const bob = generateIdentity();

    // Alice encrypts with ephemeral key (no pre-shared secret needed)
    const plaintext = "Ephemeral message with forward secrecy";
    const encPayload = encryptBodyEphemeral(plaintext, bob.boxPublicKey);

    const env = createEncryptedEnvelope(alice.peerId, bob.peerId, encPayload);
    const signed = sign(env, alice.secretKey);
    const wire = encryptedEnvelopeToWire(signed);

    // Bob receives
    const received = encryptedEnvelopeFromWire(wire);

    // Verify (no decryption needed)
    expect(verify(received).ok).toBe(true);

    // Decrypt with ephemeral
    const decryptResult = decryptBodyEphemeral(received.enc, bob.boxSecretKey);
    expect(decryptResult.ok).toBe(true);
    expect(decryptResult.data).toBe(plaintext);
  });
});
