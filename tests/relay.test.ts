/**
 * Tests for Relay Server + RelayTransport.
 *
 * All tests use ephemeral ports (port 0 → OS assigns) to avoid conflicts.
 * No real ~/.ccc/ is touched.
 */

import { describe, it, expect, afterEach } from "vitest";
import nacl from "tweetnacl";
import bs58 from "bs58";
import WebSocket from "ws";
import { createRelayServer, extractRoutingInfo } from "../src/relay-server.ts";
import type { RelayServer } from "../src/relay-server.ts";
import { RelayTransport } from "../src/relay-transport.ts";
import { generateIdentity } from "../src/identity.ts";
import { createEnvelope } from "../src/envelope.ts";
import { sign } from "../src/sign.ts";
import type { Identity } from "../src/identity.ts";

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

/**
 * Low-level WebSocket client that authenticates with a relay.
 * Used for testing relay server directly without RelayTransport.
 */
function connectAndAuth(
  relayUrl: string,
  identity: Identity,
): Promise<{
  ws: WebSocket;
  close: () => void;
}> {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(relayUrl);
    let resolved = false;

    const timer = setTimeout(() => {
      if (!resolved) {
        resolved = true;
        reject(new Error("auth timeout"));
        ws.close();
      }
    }, 5000);

    ws.on("message", (rawData: Buffer | ArrayBuffer | Buffer[]) => {
      if (resolved) return;
      let text: string;
      if (Buffer.isBuffer(rawData)) {
        text = rawData.toString("utf-8");
      } else if (Array.isArray(rawData)) {
        text = Buffer.concat(rawData).toString("utf-8");
      } else {
        text = new TextDecoder().decode(new Uint8Array(rawData as ArrayBuffer));
      }

      let msg: Record<string, unknown>;
      try {
        msg = JSON.parse(text) as Record<string, unknown>;
      } catch {
        return;
      }

      if (msg["type"] === "challenge") {
        const nonce = msg["nonce"] as string;
        const nonceBytes = new TextEncoder().encode(nonce);
        const sig = nacl.sign.detached(nonceBytes, identity.secretKey);
        ws.send(
          JSON.stringify({
            type: "auth",
            peerId: identity.peerId,
            sig: bs58.encode(sig),
          }),
        );
      } else if (msg["type"] === "authenticated") {
        clearTimeout(timer);
        resolved = true;
        resolve({
          ws,
          close: () => ws.close(),
        });
      } else if (msg["type"] === "error") {
        clearTimeout(timer);
        resolved = true;
        reject(new Error(`auth error: ${msg["reason"]}`));
      }
    });

    ws.on("error", () => {
      clearTimeout(timer);
      if (!resolved) {
        resolved = true;
        reject(new Error("ws error"));
      }
    });

    ws.on("close", () => {
      clearTimeout(timer);
      if (!resolved) {
        resolved = true;
        reject(new Error("ws closed before auth"));
      }
    });
  });
}

describe("extractRoutingInfo", () => {
  it("extracts from and to from valid envelope bytes", () => {
    const json = JSON.stringify({ v: 1, from: "alice", to: "bob", body: "hi" });
    const bytes = new TextEncoder().encode(json);
    const info = extractRoutingInfo(bytes);
    expect(info).toEqual({ from: "alice", to: "bob" });
  });

  it("returns null for invalid JSON", () => {
    const bytes = new TextEncoder().encode("not json");
    expect(extractRoutingInfo(bytes)).toBeNull();
  });

  it("returns null for missing fields", () => {
    const json = JSON.stringify({ v: 1, body: "hi" });
    const bytes = new TextEncoder().encode(json);
    expect(extractRoutingInfo(bytes)).toBeNull();
  });
});

describe("Relay Server", () => {
  const servers: RelayServer[] = [];
  const openWs: { close: () => void }[] = [];

  async function startRelay(opts?: { rateLimit?: number }): Promise<RelayServer> {
    const s = await createRelayServer({
      port: 0,
      hostname: "127.0.0.1",
      ...opts,
    });
    servers.push(s);
    return s;
  }

  afterEach(async () => {
    for (const c of openWs) {
      try {
        c.close();
      } catch {
        // ignore
      }
    }
    openWs.length = 0;

    for (const s of servers) {
      s.stop();
    }
    servers.length = 0;

    // Small delay to let sockets close
    await new Promise((r) => setTimeout(r, 50));
  });

  // --- Auth ---

  it("challenge-response auth succeeds with valid signature", async () => {
    const relay = await startRelay();
    const identity = generateIdentity();
    const url = `ws://127.0.0.1:${relay.port}/ccc/v1`;

    const conn = await connectAndAuth(url, identity);
    openWs.push(conn);
    expect(conn.ws.readyState).toBe(WebSocket.OPEN as number);
  });

  it("auth fails with wrong signature", async () => {
    const relay = await startRelay();
    const url = `ws://127.0.0.1:${relay.port}/ccc/v1`;
    const identity = generateIdentity();

    const result = await new Promise<string>((resolve, reject) => {
      const ws = new WebSocket(url);

      const timer = setTimeout(() => {
        reject(new Error("timeout"));
        ws.close();
      }, 5000);

      ws.on("message", (rawData: Buffer | ArrayBuffer | Buffer[]) => {
        let text: string;
        if (Buffer.isBuffer(rawData)) {
          text = rawData.toString("utf-8");
        } else if (Array.isArray(rawData)) {
          text = Buffer.concat(rawData).toString("utf-8");
        } else {
          text = new TextDecoder().decode(new Uint8Array(rawData as ArrayBuffer));
        }

        let msg: Record<string, unknown>;
        try {
          msg = JSON.parse(text) as Record<string, unknown>;
        } catch {
          return;
        }

        if (msg["type"] === "challenge") {
          // Send garbage signature
          ws.send(
            JSON.stringify({
              type: "auth",
              peerId: identity.peerId,
              sig: bs58.encode(new Uint8Array(64)), // all zeros — invalid
            }),
          );
        } else if (msg["type"] === "error") {
          clearTimeout(timer);
          resolve(msg["reason"] as string);
          ws.close();
        } else if (msg["type"] === "authenticated") {
          clearTimeout(timer);
          resolve("unexpectedly_authenticated");
          ws.close();
        }
      });

      ws.on("close", () => {
        clearTimeout(timer);
        // close after auth failure is expected
      });

      ws.on("error", () => {
        clearTimeout(timer);
      });
    });

    expect(result).toBe("auth_failed");
  });

  it("auth fails with invalid peerId", async () => {
    const relay = await startRelay();
    const url = `ws://127.0.0.1:${relay.port}/ccc/v1`;

    const result = await new Promise<string>((resolve, reject) => {
      const ws = new WebSocket(url);

      const timer = setTimeout(() => {
        reject(new Error("timeout"));
        ws.close();
      }, 5000);

      ws.on("message", (rawData: Buffer | ArrayBuffer | Buffer[]) => {
        let text: string;
        if (Buffer.isBuffer(rawData)) {
          text = rawData.toString("utf-8");
        } else if (Array.isArray(rawData)) {
          text = Buffer.concat(rawData).toString("utf-8");
        } else {
          text = new TextDecoder().decode(new Uint8Array(rawData as ArrayBuffer));
        }

        let msg: Record<string, unknown>;
        try {
          msg = JSON.parse(text) as Record<string, unknown>;
        } catch {
          return;
        }

        if (msg["type"] === "challenge") {
          // Send with invalid (too short) peerId
          ws.send(
            JSON.stringify({
              type: "auth",
              peerId: "invalid",
              sig: bs58.encode(new Uint8Array(64)),
            }),
          );
        } else if (msg["type"] === "error") {
          clearTimeout(timer);
          resolve(msg["reason"] as string);
          ws.close();
        }
      });

      ws.on("close", () => {
        clearTimeout(timer);
      });

      ws.on("error", () => {
        clearTimeout(timer);
      });
    });

    expect(result).toBe("auth_failed");
  });

  // --- Routing ---

  it("routes message between two authenticated peers", async () => {
    const relay = await startRelay();
    const url = `ws://127.0.0.1:${relay.port}/ccc/v1`;

    const alice = generateIdentity();
    const bob = generateIdentity();

    const aliceConn = await connectAndAuth(url, alice);
    const bobConn = await connectAndAuth(url, bob);
    openWs.push(aliceConn, bobConn);

    // Bob listens for messages
    const bobReceived: Uint8Array[] = [];
    bobConn.ws.on("message", (rawData: Buffer | ArrayBuffer | Buffer[]) => {
      if (Buffer.isBuffer(rawData)) {
        bobReceived.push(new Uint8Array(rawData.buffer, rawData.byteOffset, rawData.byteLength));
      }
    });

    // Alice sends an envelope addressed to Bob
    const envelope = createEnvelope(alice.peerId, bob.peerId, "hello bob");
    const signed = sign(envelope, alice.secretKey);
    const wireBytes = new TextEncoder().encode(JSON.stringify(signed));

    // Send as binary frame
    aliceConn.ws.send(wireBytes);

    // Wait for Bob to receive it
    await waitFor(() => bobReceived.length > 0, 2000);

    expect(bobReceived.length).toBe(1);
    // Byte preservation: received bytes should match sent bytes
    expect(bobReceived[0]!.length).toBe(wireBytes.length);
    for (let i = 0; i < wireBytes.length; i++) {
      expect(bobReceived[0]![i]).toBe(wireBytes[i]);
    }
  });

  it("returns peer_offline when recipient not connected", async () => {
    const relay = await startRelay();
    const url = `ws://127.0.0.1:${relay.port}/ccc/v1`;

    const alice = generateIdentity();
    const bob = generateIdentity();

    const aliceConn = await connectAndAuth(url, alice);
    openWs.push(aliceConn);

    // Alice sends to Bob, who isn't connected
    const envelope = createEnvelope(alice.peerId, bob.peerId, "hello bob");
    const signed = sign(envelope, alice.secretKey);
    const wireBytes = new TextEncoder().encode(JSON.stringify(signed));

    // Listen for error response
    const errors: string[] = [];
    aliceConn.ws.on("message", (rawData: Buffer | ArrayBuffer | Buffer[]) => {
      let text: string;
      if (Buffer.isBuffer(rawData)) {
        text = rawData.toString("utf-8");
      } else if (Array.isArray(rawData)) {
        text = Buffer.concat(rawData).toString("utf-8");
      } else {
        text = new TextDecoder().decode(new Uint8Array(rawData as ArrayBuffer));
      }
      try {
        const msg = JSON.parse(text) as Record<string, unknown>;
        if (msg["type"] === "error") {
          errors.push(msg["reason"] as string);
        }
      } catch {
        // binary frame, not an error
      }
    });

    aliceConn.ws.send(wireBytes);

    await waitFor(() => errors.length > 0, 2000);
    expect(errors[0]).toBe("peer_offline");
  });

  it("byte preservation through relay", async () => {
    const relay = await startRelay();
    const url = `ws://127.0.0.1:${relay.port}/ccc/v1`;

    const alice = generateIdentity();
    const bob = generateIdentity();

    const aliceConn = await connectAndAuth(url, alice);
    const bobConn = await connectAndAuth(url, bob);
    openWs.push(aliceConn, bobConn);

    const bobReceived: Uint8Array[] = [];
    bobConn.ws.on("message", (rawData: Buffer | ArrayBuffer | Buffer[]) => {
      if (Buffer.isBuffer(rawData)) {
        bobReceived.push(new Uint8Array(rawData.buffer, rawData.byteOffset, rawData.byteLength));
      }
    });

    // Create bytes that include high bytes, ensuring binary fidelity
    // We embed a valid JSON envelope for routing, but the body contains unusual chars
    const testEnvelope = JSON.stringify({
      v: 1,
      from: alice.peerId,
      to: bob.peerId,
      body: "test\x00\x01\xff",
      ts: Date.now(),
    });
    const wireBytes = new TextEncoder().encode(testEnvelope);

    aliceConn.ws.send(wireBytes);

    await waitFor(() => bobReceived.length > 0, 2000);

    expect(bobReceived[0]!.length).toBe(wireBytes.length);
    for (let i = 0; i < wireBytes.length; i++) {
      expect(bobReceived[0]![i]).toBe(wireBytes[i]);
    }
  });

  it("rate limiting kicks in", async () => {
    const RATE_LIMIT = 5; // very low limit for testing
    const relay = await startRelay({ rateLimit: RATE_LIMIT });
    const url = `ws://127.0.0.1:${relay.port}/ccc/v1`;

    const alice = generateIdentity();
    const bob = generateIdentity();

    const aliceConn = await connectAndAuth(url, alice);
    const bobConn = await connectAndAuth(url, bob);
    openWs.push(aliceConn, bobConn);

    const errors: string[] = [];
    let aliceClosed = false;
    aliceConn.ws.on("message", (rawData: Buffer | ArrayBuffer | Buffer[]) => {
      let text: string;
      if (Buffer.isBuffer(rawData)) {
        text = rawData.toString("utf-8");
      } else if (Array.isArray(rawData)) {
        text = Buffer.concat(rawData).toString("utf-8");
      } else {
        text = new TextDecoder().decode(new Uint8Array(rawData as ArrayBuffer));
      }
      try {
        const msg = JSON.parse(text) as Record<string, unknown>;
        if (msg["type"] === "error") {
          errors.push(msg["reason"] as string);
        }
      } catch {
        // ignore
      }
    });

    aliceConn.ws.on("close", () => {
      aliceClosed = true;
    });

    // Send more than the rate limit
    const envelope = JSON.stringify({
      v: 1,
      from: alice.peerId,
      to: bob.peerId,
      body: "spam",
      ts: Date.now(),
    });
    const wireBytes = new TextEncoder().encode(envelope);

    for (let i = 0; i < RATE_LIMIT + 2; i++) {
      if (aliceConn.ws.readyState === WebSocket.OPEN) {
        aliceConn.ws.send(wireBytes);
      }
    }

    // Wait for rate limit error or connection close
    await waitFor(
      () => errors.includes("rate_limited") || aliceClosed,
      3000,
    );

    expect(errors.includes("rate_limited") || aliceClosed).toBe(true);
  });

  // --- Sender verification (F4) ---

  it("rejects forwarded envelope with mismatched from field", async () => {
    const relay = await startRelay();
    const url = `ws://127.0.0.1:${relay.port}/ccc/v1`;

    const alice = generateIdentity();
    const bob = generateIdentity();
    const mallory = generateIdentity();

    const aliceConn = await connectAndAuth(url, alice);
    const bobConn = await connectAndAuth(url, bob);
    openWs.push(aliceConn, bobConn);

    const errors: string[] = [];
    aliceConn.ws.on("message", (rawData: Buffer | ArrayBuffer | Buffer[]) => {
      let text: string;
      if (Buffer.isBuffer(rawData)) {
        text = rawData.toString("utf-8");
      } else if (Array.isArray(rawData)) {
        text = Buffer.concat(rawData).toString("utf-8");
      } else {
        text = new TextDecoder().decode(new Uint8Array(rawData as ArrayBuffer));
      }
      try {
        const msg = JSON.parse(text) as Record<string, unknown>;
        if (msg["type"] === "error") {
          errors.push(msg["reason"] as string);
        }
      } catch {
        // ignore
      }
    });

    // Alice sends an envelope claiming to be from Mallory — spoofed sender
    const spoofedEnvelope = JSON.stringify({
      v: 1,
      from: mallory.peerId, // NOT alice.peerId
      to: bob.peerId,
      body: "spoofed",
      ts: Date.now(),
    });
    const wireBytes = new TextEncoder().encode(spoofedEnvelope);
    aliceConn.ws.send(wireBytes);

    await waitFor(() => errors.length > 0, 2000);
    expect(errors[0]).toBe("sender_mismatch");

    // Bob should NOT have received anything
    const bobReceived: Uint8Array[] = [];
    bobConn.ws.on("message", (rawData: Buffer | ArrayBuffer | Buffer[]) => {
      if (Buffer.isBuffer(rawData)) {
        bobReceived.push(new Uint8Array(rawData.buffer, rawData.byteOffset, rawData.byteLength));
      }
    });
    // Small wait to confirm nothing arrives
    await new Promise((r) => setTimeout(r, 200));
    expect(bobReceived.length).toBe(0);
  });

  // --- Rate limit persists across reconnects (F10) ---

  it("rate limit persists across reconnects", async () => {
    const RATE_LIMIT = 10;
    const relay = await startRelay({ rateLimit: RATE_LIMIT });
    const url = `ws://127.0.0.1:${relay.port}/ccc/v1`;

    const alice = generateIdentity();
    const bob = generateIdentity();

    // Bob stays connected throughout
    const bobConn = await connectAndAuth(url, bob);
    openWs.push(bobConn);

    // First connection: Alice sends RATE_LIMIT - 1 messages (using up most of the budget)
    const aliceConn1 = await connectAndAuth(url, alice);

    const envelope = JSON.stringify({
      v: 1,
      from: alice.peerId,
      to: bob.peerId,
      body: "msg",
      ts: Date.now(),
    });
    const wireBytes = new TextEncoder().encode(envelope);

    for (let i = 0; i < RATE_LIMIT - 1; i++) {
      aliceConn1.ws.send(wireBytes);
    }

    // Small delay to ensure messages are processed
    await new Promise((r) => setTimeout(r, 200));

    // Disconnect first connection
    aliceConn1.ws.close();
    await new Promise((r) => setTimeout(r, 100));

    // Reconnect with a new connection — budget should NOT reset
    const aliceConn2 = await connectAndAuth(url, alice);
    openWs.push(aliceConn2);

    const errors: string[] = [];
    let aliceClosed = false;
    aliceConn2.ws.on("message", (rawData: Buffer | ArrayBuffer | Buffer[]) => {
      let text: string;
      if (Buffer.isBuffer(rawData)) {
        text = rawData.toString("utf-8");
      } else if (Array.isArray(rawData)) {
        text = Buffer.concat(rawData).toString("utf-8");
      } else {
        text = new TextDecoder().decode(new Uint8Array(rawData as ArrayBuffer));
      }
      try {
        const msg = JSON.parse(text) as Record<string, unknown>;
        if (msg["type"] === "error") {
          errors.push(msg["reason"] as string);
        }
      } catch {
        // ignore
      }
    });

    aliceConn2.ws.on("close", () => {
      aliceClosed = true;
    });

    // Send 2 more — should hit the rate limit (9 + 2 > 10)
    aliceConn2.ws.send(wireBytes);
    aliceConn2.ws.send(wireBytes);

    await waitFor(
      () => errors.includes("rate_limited") || aliceClosed,
      3000,
    );

    expect(errors.includes("rate_limited") || aliceClosed).toBe(true);
  });
});

describe("RelayTransport", () => {
  const servers: RelayServer[] = [];
  const transports: RelayTransport[] = [];

  async function startRelay(): Promise<RelayServer> {
    const s = await createRelayServer({
      port: 0,
      hostname: "127.0.0.1",
    });
    servers.push(s);
    return s;
  }

  function createRelay(relayUrl: string, identity: Identity): RelayTransport {
    const t = new RelayTransport({
      relayUrl,
      identity,
      autoReconnect: false, // disable for tests to avoid hanging
    });
    transports.push(t);
    return t;
  }

  afterEach(async () => {
    for (const t of transports) {
      await t.stop();
    }
    transports.length = 0;

    for (const s of servers) {
      s.stop();
    }
    servers.length = 0;

    await new Promise((r) => setTimeout(r, 50));
  });

  it("connect, authenticate, and verify health", async () => {
    const relay = await startRelay();
    const identity = generateIdentity();
    const url = `ws://127.0.0.1:${relay.port}/ccc/v1`;

    const transport = createRelay(url, identity);
    await transport.start();

    expect(transport.authenticated).toBe(true);
    const h = await transport.health();
    expect(h.healthy).toBe(true);
    expect(h.name).toBe("relay-ws");
  });

  it("send and receive through relay", async () => {
    const relay = await startRelay();
    const alice = generateIdentity();
    const bob = generateIdentity();
    const url = `ws://127.0.0.1:${relay.port}/ccc/v1`;

    const aliceTransport = createRelay(url, alice);
    const bobTransport = createRelay(url, bob);

    await aliceTransport.start();
    await bobTransport.start();

    const bobReceived: Uint8Array[] = [];
    bobTransport.onReceive(async (bytes) => {
      bobReceived.push(bytes);
    });

    // Create, sign, and send an envelope
    const envelope = createEnvelope(alice.peerId, bob.peerId, "hello via relay");
    const signed = sign(envelope, alice.secretKey);
    const wireBytes = new TextEncoder().encode(JSON.stringify(signed));

    const result = await aliceTransport.send(wireBytes, {
      host: "127.0.0.1",
      port: relay.port,
      type: "relay",
      peerId: bob.peerId,
    });

    expect(result.ok).toBe(true);

    await waitFor(() => bobReceived.length > 0, 2000);

    expect(bobReceived.length).toBe(1);
    // Byte preservation
    expect(bobReceived[0]!.length).toBe(wireBytes.length);
    for (let i = 0; i < wireBytes.length; i++) {
      expect(bobReceived[0]![i]).toBe(wireBytes[i]);
    }
  });

  it("send fails when not connected", async () => {
    const identity = generateIdentity();
    const transport = createRelay("ws://127.0.0.1:1/ccc/v1", identity);

    // Not started — should fail
    const result = await transport.send(new Uint8Array([1, 2, 3]), {
      host: "127.0.0.1",
      port: 1,
      type: "relay",
      peerId: "nobody",
    });

    expect(result.ok).toBe(false);
    expect(result.errorKind).toBe("transport_down");
  });

  it("health reports not healthy when stopped", async () => {
    const relay = await startRelay();
    const identity = generateIdentity();
    const url = `ws://127.0.0.1:${relay.port}/ccc/v1`;

    const transport = createRelay(url, identity);
    await transport.start();
    expect((await transport.health()).healthy).toBe(true);

    await transport.stop();
    expect((await transport.health()).healthy).toBe(false);
  });

  it("start is idempotent", async () => {
    const relay = await startRelay();
    const identity = generateIdentity();
    const url = `ws://127.0.0.1:${relay.port}/ccc/v1`;

    const transport = createRelay(url, identity);
    await transport.start();
    await transport.start(); // no error
    expect(transport.authenticated).toBe(true);
  });

  it("onRelayError fires on peer_offline and populates lastRelayError", async () => {
    const relay = await startRelay();
    const alice = generateIdentity();
    const bob = generateIdentity();
    const url = `ws://127.0.0.1:${relay.port}/ccc/v1`;

    const aliceTransport = createRelay(url, alice);
    await aliceTransport.start();

    // Track errors via callback
    const errors: { reason: string; peerId?: string }[] = [];
    aliceTransport.onRelayError((reason, peerId) => {
      errors.push({ reason, peerId });
    });

    // Send to Bob who is not connected — relay will respond with peer_offline
    const envelope = createEnvelope(alice.peerId, bob.peerId, "hello offline bob");
    const signed = sign(envelope, alice.secretKey);
    const wireBytes = new TextEncoder().encode(JSON.stringify(signed));

    await aliceTransport.send(wireBytes, {
      host: "127.0.0.1",
      port: relay.port,
      type: "relay",
      peerId: bob.peerId,
    });

    // Wait for the error callback to fire
    await waitFor(() => errors.length > 0, 2000);

    expect(errors[0]!.reason).toBe("peer_offline");

    // lastRelayError should also be populated
    const lastErr = aliceTransport.lastRelayError;
    expect(lastErr).not.toBeNull();
    expect(lastErr!.reason).toBe("peer_offline");
    expect(lastErr!.ts).toBeGreaterThan(0);
  });

  it("health() includes lastRelayError after relay error", async () => {
    const relay = await startRelay();
    const alice = generateIdentity();
    const bob = generateIdentity();
    const url = `ws://127.0.0.1:${relay.port}/ccc/v1`;

    const aliceTransport = createRelay(url, alice);
    await aliceTransport.start();

    // Initially no relay error
    const h1 = await aliceTransport.health();
    expect((h1 as unknown as Record<string, unknown>)["lastRelayError"]).toBeUndefined();

    // Trigger a peer_offline error
    const errorsReceived: string[] = [];
    aliceTransport.onRelayError((reason) => {
      errorsReceived.push(reason);
    });

    const envelope = createEnvelope(alice.peerId, bob.peerId, "hello");
    const signed = sign(envelope, alice.secretKey);
    const wireBytes = new TextEncoder().encode(JSON.stringify(signed));

    await aliceTransport.send(wireBytes, {
      host: "127.0.0.1",
      port: relay.port,
      type: "relay",
      peerId: bob.peerId,
    });

    await waitFor(() => errorsReceived.length > 0, 2000);

    // Now health should include lastRelayError
    const h2 = await aliceTransport.health();
    const relayErr = (h2 as unknown as Record<string, unknown>)["lastRelayError"] as {
      reason: string;
      ts: number;
    };
    expect(relayErr).toBeDefined();
    expect(relayErr.reason).toBe("peer_offline");
    expect(relayErr.ts).toBeGreaterThan(0);
  });
});

describe("Integration: encrypted envelope through relay", () => {
  const servers: RelayServer[] = [];
  const transports: RelayTransport[] = [];

  afterEach(async () => {
    for (const t of transports) {
      await t.stop();
    }
    transports.length = 0;

    for (const s of servers) {
      s.stop();
    }
    servers.length = 0;

    await new Promise((r) => setTimeout(r, 50));
  });

  it("full encrypted envelope flow via relay", async () => {
    const { createEncryptedEnvelope, encryptedEnvelopeToWire } = await import("../src/envelope.ts");
    const { deriveSharedKey, encryptBody, decryptBody } = await import("../src/encrypt.ts");
    const { verify } = await import("../src/sign.ts");
    const { sign: signEnv } = await import("../src/sign.ts");

    const relay = await createRelayServer({ port: 0, hostname: "127.0.0.1" });
    servers.push(relay);

    const alice = generateIdentity();
    const bob = generateIdentity();
    const url = `ws://127.0.0.1:${relay.port}/ccc/v1`;

    const aliceTransport = new RelayTransport({
      relayUrl: url,
      identity: alice,
      autoReconnect: false,
    });
    const bobTransport = new RelayTransport({
      relayUrl: url,
      identity: bob,
      autoReconnect: false,
    });
    transports.push(aliceTransport, bobTransport);

    await aliceTransport.start();
    await bobTransport.start();

    const bobReceived: Uint8Array[] = [];
    bobTransport.onReceive(async (bytes) => {
      bobReceived.push(bytes);
    });

    // Alice encrypts a message for Bob
    const sharedKey = deriveSharedKey(alice.boxSecretKey, bob.boxPublicKey);
    const enc = encryptBody("secret message for bob", sharedKey);
    const envelope = createEncryptedEnvelope(alice.peerId, bob.peerId, enc);
    const signed = signEnv(envelope, alice.secretKey);
    const wireBytes = new TextEncoder().encode(JSON.stringify(signed));

    // Send through relay
    const result = await aliceTransport.send(wireBytes, {
      host: "127.0.0.1",
      port: relay.port,
      type: "relay",
      peerId: bob.peerId,
    });
    expect(result.ok).toBe(true);

    await waitFor(() => bobReceived.length > 0, 2000);

    // Bob receives the exact bytes
    const receivedBytes = bobReceived[0]!;
    expect(receivedBytes.length).toBe(wireBytes.length);

    // Bob parses and verifies
    const { encryptedEnvelopeFromWire } = await import("../src/envelope.ts");
    const wireStr = new TextDecoder().decode(receivedBytes);
    const parsed = encryptedEnvelopeFromWire(wireStr);

    // Verify signature
    const verifyResult = verify(parsed);
    expect(verifyResult.ok).toBe(true);

    // Decrypt
    const bobSharedKey = deriveSharedKey(bob.boxSecretKey, alice.boxPublicKey);
    const decrypted = decryptBody(parsed.enc, bobSharedKey);
    expect(decrypted.ok).toBe(true);
    expect(decrypted.data).toBe("secret message for bob");
  });
});
