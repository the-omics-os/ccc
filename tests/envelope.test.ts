import { describe, expect, test } from "vitest";
import {
  createEnvelope,
  envelopeToCanonical,
  envelopeToWire,
  envelopeFromWire,
} from "../src/envelope.ts";
import type { Envelope, SignedEnvelope } from "../src/envelope.ts";
import { generateIdentity } from "../src/identity.ts";

describe("envelope: createEnvelope", () => {
  test("sets v to 1", () => {
    const env = createEnvelope("from-id", "to-id", "hello");
    expect(env.v).toBe(1);
  });

  test("generates 32-char hex id (16 bytes)", () => {
    const env = createEnvelope("from-id", "to-id", "hello");
    expect(env.id).toMatch(/^[0-9a-f]{32}$/);
  });

  test("different envelopes have different ids", () => {
    const a = createEnvelope("from-id", "to-id", "hello");
    const b = createEnvelope("from-id", "to-id", "hello");
    expect(a.id).not.toBe(b.id);
  });

  test("preserves from, to, body", () => {
    const env = createEnvelope("sender", "receiver", "payload");
    expect(env.from).toBe("sender");
    expect(env.to).toBe("receiver");
    expect(env.body).toBe("payload");
  });

  test("ts is a positive integer (Unix ms)", () => {
    const before = Date.now();
    const env = createEnvelope("a", "b", "c");
    const after = Date.now();
    expect(Number.isInteger(env.ts)).toBe(true);
    expect(env.ts).toBeGreaterThanOrEqual(before);
    expect(env.ts).toBeLessThanOrEqual(after);
  });

  test("sig is undefined before signing", () => {
    const env = createEnvelope("a", "b", "c");
    expect(env.sig).toBeUndefined();
  });
});

describe("envelope: envelopeToCanonical", () => {
  test("excludes sig field", () => {
    const env: Envelope = {
      v: 1,
      id: "abc123",
      from: "sender",
      to: "receiver",
      ts: 1000,
      body: "hello",
      sig: { alg: "ed25519", val: "fakesig" },
    };
    const canonical = envelopeToCanonical(env);
    expect("sig" in canonical).toBe(false);
  });

  test("excludes undefined values", () => {
    const env = createEnvelope("a", "b", "c");
    // env.sig is undefined
    const canonical = envelopeToCanonical(env);
    expect("sig" in canonical).toBe(false);
    // All defined fields should be present
    expect("v" in canonical).toBe(true);
    expect("id" in canonical).toBe(true);
    expect("from" in canonical).toBe(true);
    expect("to" in canonical).toBe(true);
    expect("ts" in canonical).toBe(true);
    expect("body" in canonical).toBe(true);
  });

  test("preserves all non-sig fields with their values", () => {
    const env: Envelope = {
      v: 1,
      id: "deadbeef01234567deadbeef01234567",
      from: "alice",
      to: "bob",
      ts: 1700000000000,
      body: "hello world",
    };
    const canonical = envelopeToCanonical(env);
    expect(canonical["v"]).toBe(1);
    expect(canonical["id"]).toBe("deadbeef01234567deadbeef01234567");
    expect(canonical["from"]).toBe("alice");
    expect(canonical["to"]).toBe("bob");
    expect(canonical["ts"]).toBe(1700000000000);
    expect(canonical["body"]).toBe("hello world");
  });
});

describe("envelope: wire serialization round-trip", () => {
  test("envelopeToWire produces valid JSON", () => {
    const env: SignedEnvelope = {
      v: 1,
      id: "aabbccdd00112233aabbccdd00112233",
      from: "alice",
      to: "bob",
      ts: 1700000000000,
      body: "test",
      sig: { alg: "ed25519", val: "sigvalue" },
    };
    const wire = envelopeToWire(env);
    expect(() => JSON.parse(wire)).not.toThrow();
  });

  test("envelopeFromWire recovers original fields", () => {
    const original: SignedEnvelope = {
      v: 1,
      id: "aabbccdd00112233aabbccdd00112233",
      from: "alice",
      to: "bob",
      ts: 1700000000000,
      body: "test message",
      sig: { alg: "ed25519", val: "sigvalue123" },
    };
    const wire = envelopeToWire(original);
    const recovered = envelopeFromWire(wire);

    expect(recovered.v).toBe(original.v);
    expect(recovered.id).toBe(original.id);
    expect(recovered.from).toBe(original.from);
    expect(recovered.to).toBe(original.to);
    expect(recovered.ts).toBe(original.ts);
    expect(recovered.body).toBe(original.body);
    expect(recovered.sig.alg).toBe(original.sig.alg);
    expect(recovered.sig.val).toBe(original.sig.val);
  });

  test("end-to-end with real peer IDs", () => {
    const alice = generateIdentity();
    const bob = generateIdentity();
    const env: SignedEnvelope = {
      v: 1,
      id: "00112233445566778899aabbccddeeff",
      from: alice.peerId,
      to: bob.peerId,
      ts: Date.now(),
      body: "real identity test",
      sig: { alg: "ed25519", val: "placeholder" },
    };
    const wire = envelopeToWire(env);
    const recovered = envelopeFromWire(wire);
    expect(recovered.from).toBe(alice.peerId);
    expect(recovered.to).toBe(bob.peerId);
  });
});

describe("envelope: envelopeFromWire validation", () => {
  test("rejects wrong version", () => {
    const wire = JSON.stringify({
      v: 2, id: "x", from: "a", to: "b", ts: 1, body: "c",
      sig: { alg: "ed25519", val: "s" },
    });
    expect(() => envelopeFromWire(wire)).toThrow("version");
  });

  test("rejects missing id", () => {
    const wire = JSON.stringify({
      v: 1, from: "a", to: "b", ts: 1, body: "c",
      sig: { alg: "ed25519", val: "s" },
    });
    expect(() => envelopeFromWire(wire)).toThrow("id");
  });

  test("rejects missing from", () => {
    const wire = JSON.stringify({
      v: 1, id: "x", to: "b", ts: 1, body: "c",
      sig: { alg: "ed25519", val: "s" },
    });
    expect(() => envelopeFromWire(wire)).toThrow("from");
  });

  test("rejects missing to", () => {
    const wire = JSON.stringify({
      v: 1, id: "x", from: "a", ts: 1, body: "c",
      sig: { alg: "ed25519", val: "s" },
    });
    expect(() => envelopeFromWire(wire)).toThrow("to");
  });

  test("rejects non-integer ts", () => {
    const wire = JSON.stringify({
      v: 1, id: "x", from: "a", to: "b", ts: 1.5, body: "c",
      sig: { alg: "ed25519", val: "s" },
    });
    expect(() => envelopeFromWire(wire)).toThrow("ts");
  });

  test("rejects missing body", () => {
    const wire = JSON.stringify({
      v: 1, id: "x", from: "a", to: "b", ts: 1,
      sig: { alg: "ed25519", val: "s" },
    });
    expect(() => envelopeFromWire(wire)).toThrow("body");
  });

  test("rejects missing sig", () => {
    const wire = JSON.stringify({
      v: 1, id: "x", from: "a", to: "b", ts: 1, body: "c",
    });
    expect(() => envelopeFromWire(wire)).toThrow("sig");
  });

  test("rejects unsupported sig algorithm", () => {
    const wire = JSON.stringify({
      v: 1, id: "x", from: "a", to: "b", ts: 1, body: "c",
      sig: { alg: "rsa", val: "s" },
    });
    expect(() => envelopeFromWire(wire)).toThrow("alg");
  });

  test("rejects invalid JSON", () => {
    expect(() => envelopeFromWire("not json")).toThrow();
  });
});
