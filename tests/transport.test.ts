/**
 * Tests for DirectTransport — peer-to-peer WebSocket transport.
 *
 * All tests use ephemeral ports (port 0 → OS assigns) to avoid conflicts.
 * No real ~/.ccc/ is touched.
 */

import { describe, it, expect, afterEach } from "vitest";
import { DirectTransport } from "../src/direct.ts";
import type { PeerAddress } from "../src/transport.ts";

describe("DirectTransport", () => {
  const transports: DirectTransport[] = [];

  function createTransport(opts?: { bindHost?: string; bindPort?: number }): DirectTransport {
    const t = new DirectTransport(opts);
    transports.push(t);
    return t;
  }

  afterEach(async () => {
    for (const t of transports) {
      await t.stop();
    }
    transports.length = 0;
  });

  // --- Lifecycle ---

  it("start and stop lifecycle", async () => {
    const t = createTransport();

    const h1 = await t.health();
    expect(h1.healthy).toBe(false);
    expect(h1.name).toBe("direct-ws");

    await t.start();
    const h2 = await t.health();
    expect(h2.healthy).toBe(true);
    expect(t.port).toBeGreaterThan(0);

    await t.stop();
    const h3 = await t.health();
    expect(h3.healthy).toBe(false);
  });

  it("start is idempotent", async () => {
    const t = createTransport();
    await t.start();
    const port = t.port;
    await t.start(); // second call is no-op
    expect(t.port).toBe(port);
  });

  it("stop is idempotent", async () => {
    const t = createTransport();
    await t.start();
    await t.stop();
    await t.stop(); // no error
  });

  // --- Send / Receive ---

  it("send and receive on localhost", async () => {
    const sender = createTransport();
    const receiver = createTransport();
    await sender.start();
    await receiver.start();

    const received: Uint8Array[] = [];
    receiver.onReceive(async (bytes) => {
      received.push(bytes);
    });

    const message = new TextEncoder().encode('{"v":1,"from":"a","to":"b","body":"hello"}');
    const addr: PeerAddress = {
      host: "127.0.0.1",
      port: receiver.port,
      type: "direct",
    };

    const result = await sender.send(message, addr);
    expect(result.ok).toBe(true);
    expect(result.meta?.rttMs).toBeGreaterThanOrEqual(0);

    // Wait for message delivery
    await waitFor(() => received.length > 0, 2000);

    expect(received.length).toBe(1);
    expect(received[0]!.length).toBe(message.length);
  });

  it("byte preservation — sent bytes === received bytes", async () => {
    const sender = createTransport();
    const receiver = createTransport();
    await sender.start();
    await receiver.start();

    const received: Uint8Array[] = [];
    receiver.onReceive(async (bytes) => {
      received.push(bytes);
    });

    // Create bytes with all possible byte values to stress byte preservation
    const testBytes = new Uint8Array(256);
    for (let i = 0; i < 256; i++) {
      testBytes[i] = i;
    }

    const addr: PeerAddress = {
      host: "127.0.0.1",
      port: receiver.port,
      type: "direct",
    };

    const result = await sender.send(testBytes, addr);
    expect(result.ok).toBe(true);

    await waitFor(() => received.length > 0, 2000);

    expect(received.length).toBe(1);
    const got = received[0]!;
    expect(got.length).toBe(testBytes.length);
    for (let i = 0; i < testBytes.length; i++) {
      expect(got[i]).toBe(testBytes[i]);
    }
  });

  it("send to offline peer returns peer_unreachable", async () => {
    const t = createTransport();
    await t.start();

    // Use a port that's (almost certainly) not listening
    const addr: PeerAddress = {
      host: "127.0.0.1",
      port: 19999,
      type: "direct",
    };

    const result = await t.send(new Uint8Array([1, 2, 3]), addr);
    expect(result.ok).toBe(false);
    expect(result.errorKind).toBe("peer_unreachable");
  });

  it("send when transport not started returns transport_down", async () => {
    const t = createTransport();
    // Not started

    const addr: PeerAddress = {
      host: "127.0.0.1",
      port: 9999,
      type: "direct",
    };

    const result = await t.send(new Uint8Array([1, 2, 3]), addr);
    expect(result.ok).toBe(false);
    expect(result.errorKind).toBe("transport_down");
  });

  it("send with invalid address returns invalid_address", async () => {
    const t = createTransport();
    await t.start();

    const addr: PeerAddress = {
      host: "",
      port: 0,
      type: "direct",
    };

    const result = await t.send(new Uint8Array([1, 2, 3]), addr);
    expect(result.ok).toBe(false);
    expect(result.errorKind).toBe("invalid_address");
  });

  it("multiple concurrent send/receive", async () => {
    const sender = createTransport();
    const receiver = createTransport();
    await sender.start();
    await receiver.start();

    const received: Uint8Array[] = [];
    receiver.onReceive(async (bytes) => {
      received.push(bytes);
    });

    const addr: PeerAddress = {
      host: "127.0.0.1",
      port: receiver.port,
      type: "direct",
    };

    const COUNT = 5;
    const results = await Promise.all(
      Array.from({ length: COUNT }, (_, i) => {
        const msg = new TextEncoder().encode(`msg-${i}`);
        return sender.send(msg, addr);
      }),
    );

    for (const r of results) {
      expect(r.ok).toBe(true);
    }

    await waitFor(() => received.length >= COUNT, 3000);
    expect(received.length).toBe(COUNT);
  });

  it("health reports lastSeen after receiving", async () => {
    const sender = createTransport();
    const receiver = createTransport();
    await sender.start();
    await receiver.start();

    const h1 = await receiver.health();
    expect(h1.lastSeen).toBe(0);

    receiver.onReceive(async () => {});

    const addr: PeerAddress = {
      host: "127.0.0.1",
      port: receiver.port,
      type: "direct",
    };

    await sender.send(new TextEncoder().encode("ping"), addr);

    // Wait for message to be received
    await waitFor(async () => {
      const h = await receiver.health();
      return h.lastSeen > 0;
    }, 2000);

    const h2 = await receiver.health();
    expect(h2.lastSeen).toBeGreaterThan(0);
  });
});

// --- Helper ---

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
