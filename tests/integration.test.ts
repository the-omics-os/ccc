/**
 * CCC Integration Tests — end-to-end flows.
 *
 * Tests the full lifecycle:
 *   1. Generate identities
 *   2. Pair peers (in-process, simulated)
 *   3. Encrypt + sign + transport + verify + decrypt
 *   4. Both direct and relay transport
 *   5. Negative cases: tampered envelope, unknown peer
 *
 * All tests use temp directories and ephemeral ports. Never touches real ~/.ccc/.
 */

import { describe, it, expect, afterEach, beforeEach } from "vitest";
import { mkdirSync, rmSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import bs58 from "bs58";

import {
  generateIdentity,
  saveIdentity,
  loadIdentity,
} from "../src/identity.ts";
import {
  createEncryptedEnvelope,
  encryptedEnvelopeToWire,
  encryptedEnvelopeFromWire,
} from "../src/envelope.ts";
import { sign, verify } from "../src/sign.ts";
import { deriveSharedKey, encryptBody, decryptBody } from "../src/encrypt.ts";
import { savePeer, loadPeer, listPeers, getSharedKey } from "../src/peers.ts";
import { deriveSAS } from "../src/pair.ts";
import { DirectTransport } from "../src/direct.ts";
import { RelayTransport } from "../src/relay-transport.ts";
import { createRelayServer } from "../src/relay-server.ts";
import type { RelayServer } from "../src/relay-server.ts";
import type { Identity } from "../src/identity.ts";
import type { KnownPeer } from "../src/peers.ts";
import type { SignedEncryptedEnvelope } from "../src/envelope.ts";

// --- Helpers ---

async function waitFor(
  predicate: () => boolean | Promise<boolean>,
  timeoutMs: number,
): Promise<void> {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    if (await predicate()) return;
    await new Promise((r) => setTimeout(r, 20));
  }
  throw new Error(`waitFor timed out after ${timeoutMs}ms`);
}

function makeTempDir(prefix: string): string {
  const dir = join(tmpdir(), `ccc-integration-${prefix}-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`);
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  return dir;
}

function cleanupDir(dir: string): void {
  try {
    rmSync(dir, { recursive: true, force: true });
  } catch {
    // ignore
  }
}

/**
 * Simulate a pairing between two identities.
 * In-process: generate identities, exchange public keys, save as peers.
 * This bypasses the WebSocket pairing flow — we just directly save each other.
 */
function simulatePairing(
  identityA: Identity,
  identityB: Identity,
  dirA: string,
  dirB: string,
): { sas: string } {
  // Save A's identity
  saveIdentity(identityA, dirA);

  // Save B's identity
  saveIdentity(identityB, dirB);

  // A saves B as a peer
  const peerB: KnownPeer = {
    peerId: identityB.peerId,
    boxPublicKey: bs58.encode(identityB.boxPublicKey),
    name: "peer-b",
    pairedAt: Date.now(),
    transportHints: [],
  };
  savePeer(peerB, dirA);

  // B saves A as a peer
  const peerA: KnownPeer = {
    peerId: identityA.peerId,
    boxPublicKey: bs58.encode(identityA.boxPublicKey),
    name: "peer-a",
    pairedAt: Date.now(),
    transportHints: [],
  };
  savePeer(peerA, dirB);

  // Both derive the same SAS — binds identity + box keys
  const sas = deriveSAS(
    identityA.peerId,
    bs58.encode(identityA.boxPublicKey),
    identityB.peerId,
    bs58.encode(identityB.boxPublicKey),
  );

  return { sas };
}

// ---------------------------------------------------------------------------
// Full end-to-end flow via DirectTransport
// ---------------------------------------------------------------------------

describe("Integration: end-to-end via DirectTransport", () => {
  let dirA: string;
  let dirB: string;
  const transports: DirectTransport[] = [];

  beforeEach(() => {
    dirA = makeTempDir("alice");
    dirB = makeTempDir("bob");
  });

  afterEach(async () => {
    for (const t of transports) {
      await t.stop();
    }
    transports.length = 0;
    cleanupDir(dirA);
    cleanupDir(dirB);
  });

  it("full encrypt-sign-transport-verify-decrypt cycle (direct)", async () => {
    // Step 1: Generate identities
    const alice = generateIdentity();
    const bob = generateIdentity();

    // Step 2: Simulate pairing
    const { sas } = simulatePairing(alice, bob, dirA, dirB);
    expect(sas).toMatch(/^[0-9a-f]{2}:[0-9a-f]{2}:[0-9a-f]{2}:[0-9a-f]{2}$/);

    // Verify SAS is symmetric
    expect(deriveSAS(
      bob.peerId,
      bs58.encode(bob.boxPublicKey),
      alice.peerId,
      bs58.encode(alice.boxPublicKey),
    )).toBe(sas);

    // Step 3: Alice encrypts a message for Bob
    const alicePeerB = loadPeer(bob.peerId, dirA)!;
    expect(alicePeerB).not.toBeNull();

    const sharedKeyAlice = getSharedKey(alice, alicePeerB);
    const plaintext = "Hello Bob, this is a secret message from Alice!";
    const enc = encryptBody(plaintext, sharedKeyAlice);
    const envelope = createEncryptedEnvelope(alice.peerId, bob.peerId, enc);
    const signed = sign(envelope, alice.secretKey);
    const wireStr = encryptedEnvelopeToWire(signed);
    const wireBytes = new TextEncoder().encode(wireStr);

    // Step 4: Send via DirectTransport
    const senderTransport = new DirectTransport();
    const receiverTransport = new DirectTransport();
    transports.push(senderTransport, receiverTransport);

    await senderTransport.start();
    await receiverTransport.start();

    const received: Uint8Array[] = [];
    receiverTransport.onReceive(async (bytes) => {
      received.push(bytes);
    });

    const sendResult = await senderTransport.send(wireBytes, {
      host: "127.0.0.1",
      port: receiverTransport.port,
      type: "direct",
    });
    expect(sendResult.ok).toBe(true);

    await waitFor(() => received.length > 0, 3000);

    // Step 5: Bob receives and processes
    const receivedBytes = received[0]!;

    // Byte preservation
    expect(receivedBytes.length).toBe(wireBytes.length);
    for (let i = 0; i < wireBytes.length; i++) {
      expect(receivedBytes[i]).toBe(wireBytes[i]);
    }

    // Parse the wire format
    const receivedStr = new TextDecoder().decode(receivedBytes);
    const parsed = encryptedEnvelopeFromWire(receivedStr);

    // Verify signature
    const verifyResult = verify(parsed);
    expect(verifyResult.ok).toBe(true);

    // Verify sender is known
    const bobPeerA = loadPeer(parsed.from, dirB);
    expect(bobPeerA).not.toBeNull();

    // Decrypt
    const sharedKeyBob = getSharedKey(bob, bobPeerA!);
    const decrypted = decryptBody(parsed.enc, sharedKeyBob);
    expect(decrypted.ok).toBe(true);
    expect(decrypted.data).toBe(plaintext);
  });

  it("bidirectional communication", async () => {
    const alice = generateIdentity();
    const bob = generateIdentity();
    simulatePairing(alice, bob, dirA, dirB);

    const transportA = new DirectTransport();
    const transportB = new DirectTransport();
    transports.push(transportA, transportB);

    await transportA.start();
    await transportB.start();

    // Messages received by each side
    const receivedByA: Uint8Array[] = [];
    const receivedByB: Uint8Array[] = [];

    transportA.onReceive(async (bytes) => { receivedByA.push(bytes); });
    transportB.onReceive(async (bytes) => { receivedByB.push(bytes); });

    // Alice -> Bob
    const sharedKey = deriveSharedKey(alice.boxSecretKey, bob.boxPublicKey);
    const enc1 = encryptBody("alice to bob", sharedKey);
    const env1 = createEncryptedEnvelope(alice.peerId, bob.peerId, enc1);
    const signed1 = sign(env1, alice.secretKey);
    const wire1 = new TextEncoder().encode(encryptedEnvelopeToWire(signed1));

    await transportA.send(wire1, {
      host: "127.0.0.1",
      port: transportB.port,
      type: "direct",
    });

    // Bob -> Alice
    const enc2 = encryptBody("bob to alice", sharedKey);
    const env2 = createEncryptedEnvelope(bob.peerId, alice.peerId, enc2);
    const signed2 = sign(env2, bob.secretKey);
    const wire2 = new TextEncoder().encode(encryptedEnvelopeToWire(signed2));

    await transportB.send(wire2, {
      host: "127.0.0.1",
      port: transportA.port,
      type: "direct",
    });

    await waitFor(() => receivedByA.length > 0 && receivedByB.length > 0, 3000);

    // Bob decrypts Alice's message
    const parsedByBob = encryptedEnvelopeFromWire(new TextDecoder().decode(receivedByB[0]!));
    expect(verify(parsedByBob).ok).toBe(true);
    const decByBob = decryptBody(parsedByBob.enc, sharedKey);
    expect(decByBob.ok).toBe(true);
    expect(decByBob.data).toBe("alice to bob");

    // Alice decrypts Bob's message
    const parsedByAlice = encryptedEnvelopeFromWire(new TextDecoder().decode(receivedByA[0]!));
    expect(verify(parsedByAlice).ok).toBe(true);
    const decByAlice = decryptBody(parsedByAlice.enc, sharedKey);
    expect(decByAlice.ok).toBe(true);
    expect(decByAlice.data).toBe("bob to alice");
  });
});

// ---------------------------------------------------------------------------
// Full end-to-end flow via Relay
// ---------------------------------------------------------------------------

describe("Integration: end-to-end via Relay", () => {
  let dirA: string;
  let dirB: string;
  const servers: RelayServer[] = [];
  const relayTransports: RelayTransport[] = [];

  beforeEach(() => {
    dirA = makeTempDir("relay-alice");
    dirB = makeTempDir("relay-bob");
  });

  afterEach(async () => {
    for (const t of relayTransports) {
      await t.stop();
    }
    relayTransports.length = 0;

    for (const s of servers) {
      s.stop();
    }
    servers.length = 0;

    cleanupDir(dirA);
    cleanupDir(dirB);
    await new Promise((r) => setTimeout(r, 50));
  });

  it("full encrypt-sign-relay-verify-decrypt cycle", async () => {
    // Start relay
    const relay = await createRelayServer({ port: 0, hostname: "127.0.0.1" });
    servers.push(relay);

    // Generate identities
    const alice = generateIdentity();
    const bob = generateIdentity();
    simulatePairing(alice, bob, dirA, dirB);

    const relayUrl = `ws://127.0.0.1:${relay.port}/ccc/v1`;

    // Both connect and authenticate
    const aliceRelay = new RelayTransport({
      relayUrl,
      identity: alice,
      autoReconnect: false,
    });
    const bobRelay = new RelayTransport({
      relayUrl,
      identity: bob,
      autoReconnect: false,
    });
    relayTransports.push(aliceRelay, bobRelay);

    await aliceRelay.start();
    await bobRelay.start();
    expect(aliceRelay.authenticated).toBe(true);
    expect(bobRelay.authenticated).toBe(true);

    // Bob listens
    const bobReceived: Uint8Array[] = [];
    bobRelay.onReceive(async (bytes) => {
      bobReceived.push(bytes);
    });

    // Alice encrypts and sends
    const sharedKeyAlice = deriveSharedKey(alice.boxSecretKey, bob.boxPublicKey);
    const plaintext = "Top secret relay message";
    const enc = encryptBody(plaintext, sharedKeyAlice);
    const envelope = createEncryptedEnvelope(alice.peerId, bob.peerId, enc);
    const signed = sign(envelope, alice.secretKey);
    const wireBytes = new TextEncoder().encode(encryptedEnvelopeToWire(signed));

    const relayPort = relay.port;
    const sendResult = await aliceRelay.send(wireBytes, {
      host: "127.0.0.1",
      port: relayPort,
      type: "relay",
      peerId: bob.peerId,
    });
    expect(sendResult.ok).toBe(true);

    // Bob receives
    await waitFor(() => bobReceived.length > 0, 3000);

    const receivedBytes = bobReceived[0]!;

    // Byte preservation through relay
    expect(receivedBytes.length).toBe(wireBytes.length);
    for (let i = 0; i < wireBytes.length; i++) {
      expect(receivedBytes[i]).toBe(wireBytes[i]);
    }

    // Verify and decrypt
    const receivedStr = new TextDecoder().decode(receivedBytes);
    const parsed = encryptedEnvelopeFromWire(receivedStr);
    const verifyResult = verify(parsed);
    expect(verifyResult.ok).toBe(true);

    const sharedKeyBob = deriveSharedKey(bob.boxSecretKey, alice.boxPublicKey);
    const decrypted = decryptBody(parsed.enc, sharedKeyBob);
    expect(decrypted.ok).toBe(true);
    expect(decrypted.data).toBe(plaintext);
  });

  it("bidirectional communication via relay", async () => {
    const relay = await createRelayServer({ port: 0, hostname: "127.0.0.1" });
    servers.push(relay);

    const alice = generateIdentity();
    const bob = generateIdentity();
    simulatePairing(alice, bob, dirA, dirB);

    const relayUrl = `ws://127.0.0.1:${relay.port}/ccc/v1`;

    const aliceRelay = new RelayTransport({
      relayUrl,
      identity: alice,
      autoReconnect: false,
    });
    const bobRelay = new RelayTransport({
      relayUrl,
      identity: bob,
      autoReconnect: false,
    });
    relayTransports.push(aliceRelay, bobRelay);

    await aliceRelay.start();
    await bobRelay.start();

    const aliceReceived: Uint8Array[] = [];
    const bobReceived: Uint8Array[] = [];
    aliceRelay.onReceive(async (bytes) => { aliceReceived.push(bytes); });
    bobRelay.onReceive(async (bytes) => { bobReceived.push(bytes); });

    const sharedKey = deriveSharedKey(alice.boxSecretKey, bob.boxPublicKey);
    const relayPort = relay.port;

    // Alice -> Bob
    const enc1 = encryptBody("relay msg: alice to bob", sharedKey);
    const env1 = createEncryptedEnvelope(alice.peerId, bob.peerId, enc1);
    const signed1 = sign(env1, alice.secretKey);
    const wire1 = new TextEncoder().encode(encryptedEnvelopeToWire(signed1));
    await aliceRelay.send(wire1, {
      host: "127.0.0.1",
      port: relayPort,
      type: "relay",
      peerId: bob.peerId,
    });

    // Bob -> Alice
    const enc2 = encryptBody("relay msg: bob to alice", sharedKey);
    const env2 = createEncryptedEnvelope(bob.peerId, alice.peerId, enc2);
    const signed2 = sign(env2, bob.secretKey);
    const wire2 = new TextEncoder().encode(encryptedEnvelopeToWire(signed2));
    await bobRelay.send(wire2, {
      host: "127.0.0.1",
      port: relayPort,
      type: "relay",
      peerId: alice.peerId,
    });

    await waitFor(() => aliceReceived.length > 0 && bobReceived.length > 0, 3000);

    // Verify both directions
    const parsedByBob = encryptedEnvelopeFromWire(new TextDecoder().decode(bobReceived[0]!));
    expect(verify(parsedByBob).ok).toBe(true);
    expect(decryptBody(parsedByBob.enc, sharedKey).data).toBe("relay msg: alice to bob");

    const parsedByAlice = encryptedEnvelopeFromWire(new TextDecoder().decode(aliceReceived[0]!));
    expect(verify(parsedByAlice).ok).toBe(true);
    expect(decryptBody(parsedByAlice.enc, sharedKey).data).toBe("relay msg: bob to alice");
  });
});

// ---------------------------------------------------------------------------
// Negative tests
// ---------------------------------------------------------------------------

describe("Integration: negative cases", () => {
  let dirA: string;
  let dirB: string;

  beforeEach(() => {
    dirA = makeTempDir("neg-alice");
    dirB = makeTempDir("neg-bob");
  });

  afterEach(() => {
    cleanupDir(dirA);
    cleanupDir(dirB);
  });

  it("tampered envelope is rejected at verification", () => {
    const alice = generateIdentity();
    const bob = generateIdentity();
    simulatePairing(alice, bob, dirA, dirB);

    const sharedKey = deriveSharedKey(alice.boxSecretKey, bob.boxPublicKey);
    const enc = encryptBody("original message", sharedKey);
    const envelope = createEncryptedEnvelope(alice.peerId, bob.peerId, enc);
    const signed = sign(envelope, alice.secretKey);
    const wireStr = encryptedEnvelopeToWire(signed);

    // Tamper: modify the wire string (change a character in the ciphertext)
    const parsed = JSON.parse(wireStr) as Record<string, unknown>;
    const encField = parsed["enc"] as Record<string, unknown>;
    const ct = encField["ciphertext"] as string;
    // Flip a character in the ciphertext
    const tampered = ct.slice(0, 5) + (ct[5] === "a" ? "b" : "a") + ct.slice(6);
    encField["ciphertext"] = tampered;
    const tamperedWire = JSON.stringify(parsed);

    // Parse as SignedEncryptedEnvelope
    const tamperedEnvelope = encryptedEnvelopeFromWire(tamperedWire);

    // Verification should fail because the signature was over the original bytes
    const verifyResult = verify(tamperedEnvelope);
    expect(verifyResult.ok).toBe(false);
    expect(verifyResult.errorKind).toBe("bad_signature");
  });

  it("forged sender is rejected at verification", () => {
    const alice = generateIdentity();
    const bob = generateIdentity();
    const mallory = generateIdentity();

    // Mallory signs an envelope claiming to be from Alice
    const sharedKey = deriveSharedKey(mallory.boxSecretKey, bob.boxPublicKey);
    const enc = encryptBody("i am alice", sharedKey);
    // from is alice.peerId but signed with mallory's key
    const envelope = createEncryptedEnvelope(alice.peerId, bob.peerId, enc);
    const signed = sign(envelope, mallory.secretKey);

    // Verify against the claimed sender (alice) — should fail
    const verifyResult = verify(signed);
    expect(verifyResult.ok).toBe(false);
    expect(verifyResult.errorKind).toBe("bad_signature");
  });

  it("unknown peer: loadPeer returns null for unregistered peerId", () => {
    const alice = generateIdentity();
    saveIdentity(alice, dirA);

    const unknownPeerId = generateIdentity().peerId;
    const peer = loadPeer(unknownPeerId, dirA);
    expect(peer).toBeNull();
  });

  it("message from unknown peer cannot derive shared key", () => {
    const alice = generateIdentity();
    const bob = generateIdentity();
    const stranger = generateIdentity();

    // Only pair alice and bob
    simulatePairing(alice, bob, dirA, dirB);

    // Stranger sends to bob — bob does not know the stranger
    const peer = loadPeer(stranger.peerId, dirB);
    expect(peer).toBeNull();

    // Bob cannot derive a shared key with the stranger
    // (would need to call getSharedKey which requires a KnownPeer)
  });

  it("decryption fails with wrong shared key", () => {
    const alice = generateIdentity();
    const bob = generateIdentity();
    const charlie = generateIdentity();

    // Alice encrypts for Bob
    const sharedKeyAB = deriveSharedKey(alice.boxSecretKey, bob.boxPublicKey);
    const enc = encryptBody("secret for bob", sharedKeyAB);

    // Charlie tries to decrypt with wrong key
    const sharedKeyAC = deriveSharedKey(alice.boxSecretKey, charlie.boxPublicKey);
    const decrypted = decryptBody(enc, sharedKeyAC);
    expect(decrypted.ok).toBe(false);
    expect(decrypted.errorKind).toBe("decrypt_failed");
  });

  it("shared key is symmetric: A->B === B->A", () => {
    const alice = generateIdentity();
    const bob = generateIdentity();

    const keyAB = deriveSharedKey(alice.boxSecretKey, bob.boxPublicKey);
    const keyBA = deriveSharedKey(bob.boxSecretKey, alice.boxPublicKey);

    expect(keyAB.length).toBe(32);
    expect(keyBA.length).toBe(32);
    for (let i = 0; i < 32; i++) {
      expect(keyAB[i]).toBe(keyBA[i]);
    }
  });
});

// ---------------------------------------------------------------------------
// Live pairing protocol tests (WebSocket-based pair_request / pair_response)
// ---------------------------------------------------------------------------

describe("Integration: live pairing protocol", () => {
  let dirInitiator: string;
  let dirJoiner: string;
  const transports: DirectTransport[] = [];

  beforeEach(() => {
    dirInitiator = makeTempDir("pair-initiator");
    dirJoiner = makeTempDir("pair-joiner");
  });

  afterEach(async () => {
    for (const t of transports) {
      await t.stop();
    }
    transports.length = 0;
    cleanupDir(dirInitiator);
    cleanupDir(dirJoiner);
  });

  it("full pairing flow: code validation, SAS exchange, bidirectional peer save with transport hints", async () => {
    const { generatePairCode, storePendingPair, consumePendingPair } = await import("../src/pair.ts");

    // Generate identities for both sides
    const initiator = generateIdentity();
    const joiner = generateIdentity();
    saveIdentity(initiator, dirInitiator);
    saveIdentity(joiner, dirJoiner);

    // Initiator generates pair code and stores pending pair
    const pairCode = generatePairCode();
    const now = Date.now();

    // --- Initiator side: start listener ---
    const initiatorTransport = new DirectTransport({ bindHost: "127.0.0.1" });
    await initiatorTransport.start();
    transports.push(initiatorTransport);

    storePendingPair(
      {
        code: pairCode,
        ourPeerId: initiator.peerId,
        ourBoxPublicKey: bs58.encode(initiator.boxPublicKey),
        host: "127.0.0.1",
        port: initiatorTransport.port,
        createdAt: now,
        expiresAt: now + 300_000,
      },
      dirInitiator,
    );

    // --- Joiner side: start listener for response ---
    const joinerTransport = new DirectTransport({ bindHost: "127.0.0.1" });
    await joinerTransport.start();
    transports.push(joinerTransport);

    // Track what the joiner receives
    const joinerReceived: Record<string, unknown>[] = [];
    joinerTransport.onReceive(async (bytes) => {
      try {
        const text = new TextDecoder().decode(bytes);
        const msg = JSON.parse(text) as Record<string, unknown>;
        joinerReceived.push(msg);
      } catch { /* ignore */ }
    });

    // --- Initiator: handle pair_request and send pair_response ---
    const initiatorDone = new Promise<void>((resolve) => {
      initiatorTransport.onReceive(async (bytes) => {
        const text = new TextDecoder().decode(bytes);
        const msg = JSON.parse(text) as Record<string, unknown>;

        if (msg["type"] !== "pair_request") return;

        // Validate pair code via consumePendingPair
        const pending = consumePendingPair(msg["code"] as string, dirInitiator);
        expect(pending).not.toBeNull();
        expect(pending!.code).toBe(pairCode);

        const theirPeerId = msg["peerId"] as string;
        const theirBoxPublicKey = msg["boxPublicKey"] as string;
        const theirName = msg["name"] as string;
        const theirListenPort = msg["listenPort"] as number;

        // Derive SAS
        const sas = deriveSAS(
          initiator.peerId,
          bs58.encode(initiator.boxPublicKey),
          theirPeerId,
          theirBoxPublicKey,
        );

        // Send pair_response to joiner's listen port
        const pairResponse = JSON.stringify({
          type: "pair_response",
          peerId: initiator.peerId,
          boxPublicKey: bs58.encode(initiator.boxPublicKey),
          sas,
        });

        const sendResult = await initiatorTransport.send(
          new TextEncoder().encode(pairResponse),
          { host: "127.0.0.1", port: theirListenPort, type: "direct" },
        );
        expect(sendResult.ok).toBe(true);

        // Save joiner as peer with transport hints
        savePeer(
          {
            peerId: theirPeerId,
            boxPublicKey: theirBoxPublicKey,
            name: theirName,
            pairedAt: Date.now(),
            transportHints: [{ type: "direct", host: "127.0.0.1", port: theirListenPort }],
          },
          dirInitiator,
        );

        resolve();
      });
    });

    // --- Joiner: send pair_request with listenPort ---
    const pairRequest = JSON.stringify({
      type: "pair_request",
      peerId: joiner.peerId,
      boxPublicKey: bs58.encode(joiner.boxPublicKey),
      name: "joiner-test",
      code: pairCode,
      listenPort: joinerTransport.port,
    });

    const sendResult = await joinerTransport.send(
      new TextEncoder().encode(pairRequest),
      { host: "127.0.0.1", port: initiatorTransport.port, type: "direct" },
    );
    expect(sendResult.ok).toBe(true);

    // Wait for initiator to process and send response
    await initiatorDone;
    await waitFor(() => joinerReceived.length > 0, 5000);

    // --- Joiner: verify pair_response and save initiator ---
    const response = joinerReceived[0]!;
    expect(response["type"]).toBe("pair_response");
    expect(response["peerId"]).toBe(initiator.peerId);
    expect(response["boxPublicKey"]).toBe(bs58.encode(initiator.boxPublicKey));

    // Joiner derives SAS locally and verifies match
    const joinerSas = deriveSAS(
      joiner.peerId,
      bs58.encode(joiner.boxPublicKey),
      response["peerId"] as string,
      response["boxPublicKey"] as string,
    );
    expect(joinerSas).toBe(response["sas"] as string);

    // Joiner saves initiator as peer with transport hints
    savePeer(
      {
        peerId: response["peerId"] as string,
        boxPublicKey: response["boxPublicKey"] as string,
        name: "initiator-test",
        pairedAt: Date.now(),
        transportHints: [{ type: "direct", host: "127.0.0.1", port: initiatorTransport.port }],
      },
      dirJoiner,
    );

    // --- Verify bidirectional peer save ---
    const initiatorPeers = listPeers(dirInitiator);
    expect(initiatorPeers.length).toBe(1);
    expect(initiatorPeers[0]!.peerId).toBe(joiner.peerId);
    expect(initiatorPeers[0]!.name).toBe("joiner-test");
    expect(initiatorPeers[0]!.transportHints.length).toBe(1);
    expect(initiatorPeers[0]!.transportHints[0]!.type).toBe("direct");
    expect(initiatorPeers[0]!.transportHints[0]!.port).toBe(joinerTransport.port);

    const joinerPeers = listPeers(dirJoiner);
    expect(joinerPeers.length).toBe(1);
    expect(joinerPeers[0]!.peerId).toBe(initiator.peerId);
    expect(joinerPeers[0]!.name).toBe("initiator-test");
    expect(joinerPeers[0]!.transportHints.length).toBe(1);
    expect(joinerPeers[0]!.transportHints[0]!.type).toBe("direct");
    expect(joinerPeers[0]!.transportHints[0]!.port).toBe(initiatorTransport.port);

    // --- Verify the pair code is consumed (one-use) ---
    const reused = consumePendingPair(pairCode, dirInitiator);
    expect(reused).toBeNull();
  });

  it("initiator rejects pair_request with wrong code", async () => {
    const { generatePairCode, storePendingPair, consumePendingPair } = await import("../src/pair.ts");

    const initiator = generateIdentity();
    const joiner = generateIdentity();
    saveIdentity(initiator, dirInitiator);
    saveIdentity(joiner, dirJoiner);

    const pairCode = generatePairCode();
    const wrongCode = "zzzzz"; // definitely not the right code
    const now = Date.now();

    const initiatorTransport = new DirectTransport({ bindHost: "127.0.0.1" });
    await initiatorTransport.start();
    transports.push(initiatorTransport);

    storePendingPair(
      {
        code: pairCode,
        ourPeerId: initiator.peerId,
        ourBoxPublicKey: bs58.encode(initiator.boxPublicKey),
        host: "127.0.0.1",
        port: initiatorTransport.port,
        createdAt: now,
        expiresAt: now + 300_000,
      },
      dirInitiator,
    );

    // Initiator's handler: validate code
    let codeRejected = false;
    initiatorTransport.onReceive(async (bytes) => {
      const text = new TextDecoder().decode(bytes);
      const msg = JSON.parse(text) as Record<string, unknown>;

      if (msg["type"] !== "pair_request") return;

      const pending = consumePendingPair(msg["code"] as string, dirInitiator);
      if (!pending) {
        codeRejected = true;
        return;
      }
    });

    // Joiner sends pair_request with the WRONG code
    const joinerTransport = new DirectTransport({ bindHost: "127.0.0.1" });
    await joinerTransport.start();
    transports.push(joinerTransport);

    const pairRequest = JSON.stringify({
      type: "pair_request",
      peerId: joiner.peerId,
      boxPublicKey: bs58.encode(joiner.boxPublicKey),
      name: "attacker",
      code: wrongCode,
      listenPort: joinerTransport.port,
    });

    await joinerTransport.send(
      new TextEncoder().encode(pairRequest),
      { host: "127.0.0.1", port: initiatorTransport.port, type: "direct" },
    );

    await waitFor(() => codeRejected, 5000);

    // No peer was saved on the initiator side
    expect(listPeers(dirInitiator).length).toBe(0);

    // The real code is still available (wasn't consumed by the wrong attempt)
    const stillValid = consumePendingPair(pairCode, dirInitiator);
    expect(stillValid).not.toBeNull();
    expect(stillValid!.code).toBe(pairCode);
  });

  it("paired peers can exchange encrypted messages using saved transport hints", async () => {
    const { generatePairCode, storePendingPair, consumePendingPair: consumePP } = await import("../src/pair.ts");

    const alice = generateIdentity();
    const bob = generateIdentity();
    saveIdentity(alice, dirInitiator);
    saveIdentity(bob, dirJoiner);

    const pairCode = generatePairCode();
    const now = Date.now();

    // Set up transports
    const aliceTransport = new DirectTransport({ bindHost: "127.0.0.1" });
    const bobTransport = new DirectTransport({ bindHost: "127.0.0.1" });
    await aliceTransport.start();
    await bobTransport.start();
    transports.push(aliceTransport, bobTransport);

    // Store pending pair on Alice's side
    storePendingPair(
      {
        code: pairCode,
        ourPeerId: alice.peerId,
        ourBoxPublicKey: bs58.encode(alice.boxPublicKey),
        host: "127.0.0.1",
        port: aliceTransport.port,
        createdAt: now,
        expiresAt: now + 300_000,
      },
      dirInitiator,
    );

    // Perform the pairing flow
    const pairingDone = new Promise<void>((resolve) => {
      aliceTransport.onReceive(async (bytes) => {
        const text = new TextDecoder().decode(bytes);
        const msg = JSON.parse(text) as Record<string, unknown>;
        if (msg["type"] !== "pair_request") return;

        const pending = consumePP(msg["code"] as string, dirInitiator);
        if (!pending) return;

        const theirPort = msg["listenPort"] as number;

        // Send pair_response
        const sas = deriveSAS(
          alice.peerId, bs58.encode(alice.boxPublicKey),
          msg["peerId"] as string, msg["boxPublicKey"] as string,
        );
        await aliceTransport.send(
          new TextEncoder().encode(JSON.stringify({
            type: "pair_response",
            peerId: alice.peerId,
            boxPublicKey: bs58.encode(alice.boxPublicKey),
            sas,
          })),
          { host: "127.0.0.1", port: theirPort, type: "direct" },
        );

        // Save Bob as peer
        savePeer({
          peerId: msg["peerId"] as string,
          boxPublicKey: msg["boxPublicKey"] as string,
          name: "bob",
          pairedAt: Date.now(),
          transportHints: [{ type: "direct", host: "127.0.0.1", port: theirPort }],
        }, dirInitiator);

        resolve();
      });
    });

    // Bob sends pair_request
    const bobResponsePromise = new Promise<Record<string, unknown>>((resolve) => {
      bobTransport.onReceive(async (bytes) => {
        const text = new TextDecoder().decode(bytes);
        const msg = JSON.parse(text) as Record<string, unknown>;
        if (msg["type"] === "pair_response") resolve(msg);
      });
    });

    await bobTransport.send(
      new TextEncoder().encode(JSON.stringify({
        type: "pair_request",
        peerId: bob.peerId,
        boxPublicKey: bs58.encode(bob.boxPublicKey),
        name: "bob",
        code: pairCode,
        listenPort: bobTransport.port,
      })),
      { host: "127.0.0.1", port: aliceTransport.port, type: "direct" },
    );

    await pairingDone;
    const resp = await bobResponsePromise;

    // Bob saves Alice as peer
    savePeer({
      peerId: resp["peerId"] as string,
      boxPublicKey: resp["boxPublicKey"] as string,
      name: "alice",
      pairedAt: Date.now(),
      transportHints: [{ type: "direct", host: "127.0.0.1", port: aliceTransport.port }],
    }, dirJoiner);

    // Now use the saved transport hints to send an encrypted message
    const alicePeerBob = loadPeer(bob.peerId, dirInitiator)!;
    expect(alicePeerBob).not.toBeNull();
    expect(alicePeerBob.transportHints.length).toBe(1);

    const sharedKey = getSharedKey(alice, alicePeerBob);
    const { encryptBody } = await import("../src/encrypt.ts");
    const {
      createEncryptedEnvelope,
      encryptedEnvelopeToWire,
      encryptedEnvelopeFromWire,
    } = await import("../src/envelope.ts");
    const { sign: signEnv, verify: verifyEnv } = await import("../src/sign.ts");
    const { decryptBody } = await import("../src/encrypt.ts");

    const enc = encryptBody("hello from alice after pairing", sharedKey);
    const envelope = createEncryptedEnvelope(alice.peerId, bob.peerId, enc);
    const signed = signEnv(envelope, alice.secretKey);
    const wireBytes = new TextEncoder().encode(encryptedEnvelopeToWire(signed));

    // Use the transport hint to reach Bob
    const hint = alicePeerBob.transportHints[0]!;
    const received: Uint8Array[] = [];

    // Replace Bob's receive handler for encrypted messages
    bobTransport.onReceive(async (bytes) => {
      received.push(bytes);
    });

    const sendResult = await aliceTransport.send(wireBytes, {
      host: hint.host,
      port: hint.port,
      type: hint.type,
    });
    expect(sendResult.ok).toBe(true);

    await waitFor(() => received.length > 0, 3000);

    // Bob decrypts
    const bobPeerAlice = loadPeer(alice.peerId, dirJoiner)!;
    const bobSharedKey = getSharedKey(bob, bobPeerAlice);
    const parsed = encryptedEnvelopeFromWire(new TextDecoder().decode(received[0]!));
    expect(verifyEnv(parsed).ok).toBe(true);
    const decrypted = decryptBody(parsed.enc, bobSharedKey);
    expect(decrypted.ok).toBe(true);
    expect(decrypted.data).toBe("hello from alice after pairing");
  });
});

// ---------------------------------------------------------------------------
// CLI function tests
// ---------------------------------------------------------------------------

describe("Integration: CLI functions", () => {
  let tempDir: string;
  let originalEnv: string | undefined;

  beforeEach(() => {
    tempDir = makeTempDir("cli");
    originalEnv = process.env["CCC_HOME"];
    process.env["CCC_HOME"] = tempDir;
  });

  afterEach(() => {
    if (originalEnv !== undefined) {
      process.env["CCC_HOME"] = originalEnv;
    } else {
      delete process.env["CCC_HOME"];
    }
    cleanupDir(tempDir);
  });

  it("parseArgs parses commands, positional args, and flags", async () => {
    const { parseArgs } = await import("../src/cli.ts");

    const result = parseArgs(["node", "cli.ts", "pair", "abcde", "--host", "192.168.1.1", "--port", "9999"]);
    expect(result.command).toBe("pair");
    expect(result.args).toEqual(["abcde"]);
    expect(result.flags["host"]).toBe("192.168.1.1");
    expect(result.flags["port"]).toBe("9999");
  });

  it("parseArgs handles boolean flags", async () => {
    const { parseArgs } = await import("../src/cli.ts");

    const result = parseArgs(["node", "cli.ts", "keygen", "--force"]);
    expect(result.command).toBe("keygen");
    expect(result.flags["force"]).toBe("true");
  });

  it("parseArgs handles empty argv", async () => {
    const { parseArgs } = await import("../src/cli.ts");

    const result = parseArgs(["node", "cli.ts"]);
    expect(result.command).toBe("");
    expect(result.args).toEqual([]);
  });

  it("cccHome uses CCC_HOME env var", async () => {
    const { cccHome } = await import("../src/cli.ts");
    expect(cccHome()).toBe(tempDir);
  });

  it("keygen generates identity", async () => {
    const { cmdKeygen } = await import("../src/cli.ts");

    // Capture stdout
    const origWrite = process.stdout.write;
    const output: string[] = [];
    process.stdout.write = ((chunk: string) => {
      output.push(chunk);
      return true;
    }) as typeof process.stdout.write;

    try {
      const code = cmdKeygen({});
      expect(code).toBe(0);
    } finally {
      process.stdout.write = origWrite;
    }

    const joined = output.join("");
    expect(joined).toContain("identity generated");
    expect(joined).toContain("peerId:");

    // Verify identity file was created
    const identity = loadIdentity(tempDir);
    expect(identity.peerId).toBeTruthy();
    expect(identity.publicKey.length).toBe(32);
    expect(identity.boxPublicKey.length).toBe(32);
  });

  it("keygen refuses to overwrite without --force", async () => {
    const { cmdKeygen } = await import("../src/cli.ts");

    // First keygen
    cmdKeygen({});

    // Capture stderr for second keygen
    const origWrite = process.stderr.write;
    const errors: string[] = [];
    process.stderr.write = ((chunk: string) => {
      errors.push(chunk);
      return true;
    }) as typeof process.stderr.write;

    try {
      const code = cmdKeygen({});
      expect(code).toBe(1);
    } finally {
      process.stderr.write = origWrite;
    }

    const joined = errors.join("");
    expect(joined).toContain("already exists");
  });

  it("keygen --force overwrites existing identity", async () => {
    const { cmdKeygen } = await import("../src/cli.ts");

    // First keygen
    cmdKeygen({});
    const first = loadIdentity(tempDir);

    // Suppress stdout for second keygen
    const origWrite = process.stdout.write;
    process.stdout.write = (() => true) as typeof process.stdout.write;
    try {
      const code = cmdKeygen({ force: "true" });
      expect(code).toBe(0);
    } finally {
      process.stdout.write = origWrite;
    }

    const second = loadIdentity(tempDir);
    // New identity should be different
    expect(second.peerId).not.toBe(first.peerId);
  });

  it("whoami prints identity info", async () => {
    const { cmdKeygen, cmdWhoami } = await import("../src/cli.ts");

    // Suppress keygen output
    const origWrite = process.stdout.write;
    process.stdout.write = (() => true) as typeof process.stdout.write;
    cmdKeygen({});
    process.stdout.write = origWrite;

    const output: string[] = [];
    process.stdout.write = ((chunk: string) => {
      output.push(chunk);
      return true;
    }) as typeof process.stdout.write;

    try {
      const code = cmdWhoami();
      expect(code).toBe(0);
    } finally {
      process.stdout.write = origWrite;
    }

    const joined = output.join("");
    expect(joined).toContain("peerId:");
    expect(joined).toContain("boxPublicKey:");
    expect(joined).toContain("keyFile:");
  });

  it("whoami fails without identity", async () => {
    const { cmdWhoami } = await import("../src/cli.ts");

    const origWrite = process.stderr.write;
    const errors: string[] = [];
    process.stderr.write = ((chunk: string) => {
      errors.push(chunk);
      return true;
    }) as typeof process.stderr.write;

    try {
      const code = cmdWhoami();
      expect(code).toBe(1);
    } finally {
      process.stderr.write = origWrite;
    }

    expect(errors.join("")).toContain("no identity found");
  });

  it("peers lists empty when no peers", async () => {
    const { cmdPeers } = await import("../src/cli.ts");

    const output: string[] = [];
    const origWrite = process.stdout.write;
    process.stdout.write = ((chunk: string) => {
      output.push(chunk);
      return true;
    }) as typeof process.stdout.write;

    try {
      const code = cmdPeers([], {});
      expect(code).toBe(0);
    } finally {
      process.stdout.write = origWrite;
    }

    expect(output.join("")).toContain("no peers");
  });

  it("peers lists saved peers", async () => {
    const { cmdPeers } = await import("../src/cli.ts");

    // Save a peer directly
    const peer: KnownPeer = {
      peerId: generateIdentity().peerId,
      boxPublicKey: bs58.encode(generateIdentity().boxPublicKey),
      name: "test-peer",
      pairedAt: Date.now(),
      transportHints: [],
    };
    savePeer(peer, tempDir);

    const output: string[] = [];
    const origWrite = process.stdout.write;
    process.stdout.write = ((chunk: string) => {
      output.push(chunk);
      return true;
    }) as typeof process.stdout.write;

    try {
      const code = cmdPeers([], {});
      expect(code).toBe(0);
    } finally {
      process.stdout.write = origWrite;
    }

    const joined = output.join("");
    expect(joined).toContain("peers (1)");
    expect(joined).toContain("test-peer");
  });

  it("peers remove deletes a peer", async () => {
    const { cmdPeers } = await import("../src/cli.ts");

    const identity = generateIdentity();
    const peer: KnownPeer = {
      peerId: identity.peerId,
      boxPublicKey: bs58.encode(identity.boxPublicKey),
      name: "removable",
      pairedAt: Date.now(),
      transportHints: [],
    };
    savePeer(peer, tempDir);

    // Verify peer exists
    expect(listPeers(tempDir).length).toBe(1);

    const origWrite = process.stdout.write;
    process.stdout.write = (() => true) as typeof process.stdout.write;

    try {
      const code = cmdPeers(["remove", identity.peerId], {});
      expect(code).toBe(0);
    } finally {
      process.stdout.write = origWrite;
    }

    expect(listPeers(tempDir).length).toBe(0);
  });

  it("peers remove fails for unknown peer", async () => {
    const { cmdPeers } = await import("../src/cli.ts");

    const origErr = process.stderr.write;
    const errors: string[] = [];
    process.stderr.write = ((chunk: string) => {
      errors.push(chunk);
      return true;
    }) as typeof process.stderr.write;

    try {
      const code = cmdPeers(["remove", "nonexistent"], {});
      expect(code).toBe(1);
    } finally {
      process.stderr.write = origErr;
    }

    expect(errors.join("")).toContain("peer not found");
  });

  it("status shows system info", async () => {
    const { cmdKeygen, cmdStatus } = await import("../src/cli.ts");

    // Suppress keygen output
    const origWrite = process.stdout.write;
    process.stdout.write = (() => true) as typeof process.stdout.write;
    cmdKeygen({});
    process.stdout.write = origWrite;

    // Save a peer
    const peer: KnownPeer = {
      peerId: generateIdentity().peerId,
      boxPublicKey: bs58.encode(generateIdentity().boxPublicKey),
      name: "status-peer",
      pairedAt: Date.now(),
      transportHints: [],
    };
    savePeer(peer, tempDir);

    const output: string[] = [];
    process.stdout.write = ((chunk: string) => {
      output.push(chunk);
      return true;
    }) as typeof process.stdout.write;

    try {
      const code = cmdStatus();
      expect(code).toBe(0);
    } finally {
      process.stdout.write = origWrite;
    }

    const joined = output.join("");
    expect(joined).toContain("CCC Status");
    expect(joined).toContain("identity:");
    expect(joined).toContain("peers: 1");
  });

  it("status without identity shows none", async () => {
    const { cmdStatus } = await import("../src/cli.ts");

    const output: string[] = [];
    const origWrite = process.stdout.write;
    process.stdout.write = ((chunk: string) => {
      output.push(chunk);
      return true;
    }) as typeof process.stdout.write;

    try {
      const code = cmdStatus();
      expect(code).toBe(0);
    } finally {
      process.stdout.write = origWrite;
    }

    const joined = output.join("");
    expect(joined).toContain("identity: none");
  });

  it("help prints usage", async () => {
    const { cmdHelp } = await import("../src/cli.ts");

    const output: string[] = [];
    const origWrite = process.stdout.write;
    process.stdout.write = ((chunk: string) => {
      output.push(chunk);
      return true;
    }) as typeof process.stdout.write;

    try {
      const code = cmdHelp();
      expect(code).toBe(0);
    } finally {
      process.stdout.write = origWrite;
    }

    const joined = output.join("");
    expect(joined).toContain("CCC");
    expect(joined).toContain("keygen");
    expect(joined).toContain("whoami");
    expect(joined).toContain("pair");
    expect(joined).toContain("peers");
    expect(joined).toContain("relay");
    expect(joined).toContain("status");
    expect(joined).toContain("send");
  });
});

// ---------------------------------------------------------------------------
// Identity persistence round-trip
// ---------------------------------------------------------------------------

describe("Integration: identity persistence", () => {
  let tempDir: string;

  beforeEach(() => {
    tempDir = makeTempDir("persist");
  });

  afterEach(() => {
    cleanupDir(tempDir);
  });

  it("save + load round-trip preserves all key material", () => {
    const original = generateIdentity();
    saveIdentity(original, tempDir);
    const loaded = loadIdentity(tempDir);

    expect(loaded.peerId).toBe(original.peerId);
    expect(loaded.publicKey.length).toBe(32);
    expect(loaded.secretKey.length).toBe(64);
    expect(loaded.boxPublicKey.length).toBe(32);
    expect(loaded.boxSecretKey.length).toBe(32);

    // Verify byte-level equality
    for (let i = 0; i < 32; i++) {
      expect(loaded.publicKey[i]).toBe(original.publicKey[i]);
      expect(loaded.boxPublicKey[i]).toBe(original.boxPublicKey[i]);
      expect(loaded.boxSecretKey[i]).toBe(original.boxSecretKey[i]);
    }
  });

  it("loaded identity can sign and verify", () => {
    const identity = generateIdentity();
    saveIdentity(identity, tempDir);
    const loaded = loadIdentity(tempDir);

    const enc = encryptBody("test", deriveSharedKey(loaded.boxSecretKey, loaded.boxPublicKey));
    const envelope = createEncryptedEnvelope(loaded.peerId, loaded.peerId, enc);
    const signed = sign(envelope, loaded.secretKey);
    const result = verify(signed);
    expect(result.ok).toBe(true);
  });

  it("loaded identity can encrypt and decrypt", () => {
    const alice = generateIdentity();
    const bob = generateIdentity();
    saveIdentity(alice, tempDir);

    const loaded = loadIdentity(tempDir);
    const sharedKey = deriveSharedKey(loaded.boxSecretKey, bob.boxPublicKey);
    const enc = encryptBody("persistence test", sharedKey);

    const bobSharedKey = deriveSharedKey(bob.boxSecretKey, loaded.boxPublicKey);
    const dec = decryptBody(enc, bobSharedKey);
    expect(dec.ok).toBe(true);
    expect(dec.data).toBe("persistence test");
  });
});
