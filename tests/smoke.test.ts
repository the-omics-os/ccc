import { describe, expect, test } from "vitest";
import nacl from "tweetnacl";
import bs58 from "bs58";
import { VERSION } from "../src/index";

describe("smoke: tweetnacl", () => {
  test("ed25519 keypair generation produces 32-byte public key", () => {
    const kp = nacl.sign.keyPair();
    expect(kp.publicKey).toBeInstanceOf(Uint8Array);
    expect(kp.publicKey.length).toBe(32);
    expect(kp.secretKey.length).toBe(64);
  });

  test("ed25519 sign and verify round-trips", () => {
    const kp = nacl.sign.keyPair();
    const message = new TextEncoder().encode("hello CCC");

    const signed = nacl.sign(message, kp.secretKey);
    const opened = nacl.sign.open(signed, kp.publicKey);

    expect(opened).not.toBeNull();
    expect(new TextDecoder().decode(opened!)).toBe("hello CCC");
  });

  test("ed25519 detached sign and verify round-trips", () => {
    const kp = nacl.sign.keyPair();
    const message = new TextEncoder().encode("detached signature test");

    const signature = nacl.sign.detached(message, kp.secretKey);
    expect(signature.length).toBe(64);

    const valid = nacl.sign.detached.verify(message, signature, kp.publicKey);
    expect(valid).toBe(true);
  });

  test("ed25519 verify rejects wrong public key", () => {
    const kp1 = nacl.sign.keyPair();
    const kp2 = nacl.sign.keyPair();
    const message = new TextEncoder().encode("tamper test");

    const signature = nacl.sign.detached(message, kp1.secretKey);
    const valid = nacl.sign.detached.verify(message, signature, kp2.publicKey);
    expect(valid).toBe(false);
  });

  test("x25519 box keypair generation works", () => {
    const kp = nacl.box.keyPair();
    expect(kp.publicKey.length).toBe(32);
    expect(kp.secretKey.length).toBe(32);
  });
});

describe("smoke: bs58", () => {
  test("encode and decode round-trips", () => {
    const original = new Uint8Array([1, 2, 3, 4, 5]);
    const encoded = bs58.encode(original);
    expect(typeof encoded).toBe("string");
    expect(encoded.length).toBeGreaterThan(0);

    const decoded = bs58.decode(encoded);
    expect(decoded).toEqual(original);
  });

  test("ed25519 public key encodes to ~44 char base58 peer ID", () => {
    const kp = nacl.sign.keyPair();
    const peerId = bs58.encode(kp.publicKey);

    expect(typeof peerId).toBe("string");
    // 32 bytes in base58 is typically 43-44 characters
    expect(peerId.length).toBeGreaterThanOrEqual(40);
    expect(peerId.length).toBeLessThanOrEqual(46);

    // Verify round-trip
    const decoded = bs58.decode(peerId);
    expect(decoded).toEqual(kp.publicKey);
  });

  test("different keypairs produce different peer IDs", () => {
    const kp1 = nacl.sign.keyPair();
    const kp2 = nacl.sign.keyPair();
    const id1 = bs58.encode(kp1.publicKey);
    const id2 = bs58.encode(kp2.publicKey);

    expect(id1).not.toBe(id2);
  });
});

describe("smoke: CCC module", () => {
  test("VERSION is exported", () => {
    expect(VERSION).toBe("0.1.0");
  });
});
