/**
 * CCC Relay Server — stateless encrypted envelope relay.
 *
 * Design:
 *   - No database, no accounts. Peers connect via WebSocket, authenticate, route messages.
 *   - Challenge-response auth: server sends nonce → client signs with ed25519 → server verifies.
 *   - Routing: peek at envelope JSON for "to" field → forward binary frame to connected peer.
 *   - Rate limiting: 100 msg/min per peer (configurable).
 *   - The relay NEVER decrypts — it peeks at cleartext routing fields (from/to), body is encrypted.
 *   - Byte preservation: relay forwards exact bytes, never re-serializes.
 *
 * Run as: npx tsx src/relay-server.ts --port 9999
 * Or via CLI: ccc relay --port 9999
 */

import { createServer, type Server as HttpServer } from "node:http";
import { WebSocketServer, WebSocket } from "ws";
import nacl from "tweetnacl";
import bs58 from "bs58";

const WS_PATH = "/ccc/v1";
const DEFAULT_PORT = 9999;
const DEFAULT_RATE_LIMIT = 100; // messages per minute
const MAX_MESSAGE_SIZE = 1_048_576; // 1MB
const AUTH_TIMEOUT_MS = 10_000; // 10s to complete auth

/** Relay protocol messages (JSON, sent as text frames during auth). */
export interface ChallengeMessage {
  type: "challenge";
  nonce: string; // 32 random bytes, hex encoded
  ts: number;    // unix ms
}

export interface AuthMessage {
  type: "auth";
  peerId: string; // base58 ed25519 public key
  sig: string;    // base58(nacl.sign.detached(nonceBytes, secretKey))
}

export interface AuthenticatedMessage {
  type: "authenticated";
}

export interface ErrorMessage {
  type: "error";
  reason: string;
  peerId?: string;
}

export type RelayMessage = ChallengeMessage | AuthMessage | AuthenticatedMessage | ErrorMessage;

/** Per-connection state stored in ws.data. */
export interface RelayWSData {
  peerId: string | null;
  nonce: string | null;
  authenticatedAt: number | null;
  /** Sliding window: timestamps of messages in the last minute. */
  messageTimes: number[];
}

/** Return type of createRelayServer. */
export interface RelayServer {
  httpServer: HttpServer;
  wss: WebSocketServer;
  port: number;
  /** Stop the relay (close http + ws). Accepts optional force boolean for compat. */
  stop: (force?: boolean) => void;
}

/** Connected peer registry entry. */
interface ConnectedPeer {
  peerId: string;
  ws: WebSocket;
  authenticatedAt: number;
}

/**
 * Extract routing info from envelope bytes without re-serializing.
 * Parses JSON to read `to` and `from` fields, but the original bytes
 * are forwarded as-is to preserve byte identity.
 */
export function extractRoutingInfo(
  bytes: Uint8Array,
): { from: string; to: string } | null {
  try {
    const text = new TextDecoder().decode(bytes);
    const obj = JSON.parse(text) as Record<string, unknown>;
    const from = obj["from"];
    const to = obj["to"];
    if (typeof from === "string" && typeof to === "string") {
      return { from, to };
    }
    return null;
  } catch {
    return null;
  }
}

/** Create and start a relay server. Returns a Promise that resolves to a RelayServer object. */
export async function createRelayServer(options: {
  port?: number;
  hostname?: string;
  rateLimit?: number;
}): Promise<RelayServer> {
  const port = options.port ?? DEFAULT_PORT;
  const hostname = options.hostname ?? "0.0.0.0";
  const rateLimit = options.rateLimit ?? DEFAULT_RATE_LIMIT;

  /** In-memory peer registry: peerId → ConnectedPeer */
  const peers = new Map<string, ConnectedPeer>();

  /** Per-connection state: ws → RelayWSData */
  const wsData = new WeakMap<WebSocket, RelayWSData>();

  /** Server-level rate limit buckets: peerId → message timestamps.
   *  Keyed by peerId so reconnects don't reset the budget. */
  const rateBuckets = new Map<string, number[]>();

  /** Generate a 32-byte random hex nonce. */
  function generateNonce(): string {
    const bytes = new Uint8Array(32);
    crypto.getRandomValues(bytes);
    return Array.from(bytes)
      .map((b) => b.toString(16).padStart(2, "0"))
      .join("");
  }

  /** Get or create per-connection data. */
  function getData(ws: WebSocket): RelayWSData {
    let data = wsData.get(ws);
    if (!data) {
      data = {
        peerId: null,
        nonce: null,
        authenticatedAt: null,
        messageTimes: [],
      };
      wsData.set(ws, data);
    }
    return data;
  }

  /** Check rate limit for a peer. Uses server-level buckets keyed by peerId
   *  so that reconnecting doesn't reset the budget. */
  function checkRateLimit(peerId: string): boolean {
    const now = Date.now();
    const windowStart = now - 60_000; // 1 minute window
    let times = rateBuckets.get(peerId);
    if (!times) {
      times = [];
      rateBuckets.set(peerId, times);
    }
    // Prune old entries
    const pruned = times.filter((t) => t > windowStart);
    rateBuckets.set(peerId, pruned);
    if (pruned.length >= rateLimit) {
      return false;
    }
    pruned.push(now);
    return true;
  }

  /** Verify challenge-response authentication. */
  function verifyAuth(
    nonce: string,
    peerId: string,
    sigBase58: string,
  ): boolean {
    try {
      // Decode peerId to get ed25519 public key
      const publicKey = bs58.decode(peerId);
      if (publicKey.length !== 32) return false;

      // Decode signature
      const sig = bs58.decode(sigBase58);
      if (sig.length !== 64) return false;

      // The nonce is hex-encoded; client signs the raw hex string bytes
      const nonceBytes = new TextEncoder().encode(nonce);

      // Verify: sig must be valid for nonceBytes under publicKey
      return nacl.sign.detached.verify(nonceBytes, sig, publicKey);
    } catch {
      return false;
    }
  }

  function handleAuthMessage(
    ws: WebSocket,
    message: Buffer | ArrayBuffer | Buffer[],
  ): void {
    const data = getData(ws);
    let text: string;
    if (Buffer.isBuffer(message)) {
      text = message.toString("utf-8");
    } else if (typeof message === "string") {
      text = message;
    } else if (Array.isArray(message)) {
      text = Buffer.concat(message).toString("utf-8");
    } else {
      text = new TextDecoder().decode(new Uint8Array(message as ArrayBuffer));
    }

    let parsed: Record<string, unknown>;
    try {
      parsed = JSON.parse(text) as Record<string, unknown>;
    } catch {
      const err: ErrorMessage = { type: "error", reason: "invalid_json" };
      ws.send(JSON.stringify(err));
      ws.close(4002, "invalid json");
      return;
    }

    if (parsed["type"] !== "auth") {
      const err: ErrorMessage = {
        type: "error",
        reason: "expected_auth_message",
      };
      ws.send(JSON.stringify(err));
      ws.close(4003, "expected auth");
      return;
    }

    const peerId = parsed["peerId"];
    const sig = parsed["sig"];
    const nonce = data.nonce;

    if (typeof peerId !== "string" || typeof sig !== "string" || !nonce) {
      const err: ErrorMessage = {
        type: "error",
        reason: "auth_missing_fields",
      };
      ws.send(JSON.stringify(err));
      ws.close(4004, "missing fields");
      return;
    }

    if (!verifyAuth(nonce, peerId, sig)) {
      const err: ErrorMessage = {
        type: "error",
        reason: "auth_failed",
      };
      ws.send(JSON.stringify(err));
      ws.close(4005, "auth failed");
      return;
    }

    // Auth succeeded
    const now = Date.now();
    data.peerId = peerId;
    data.authenticatedAt = now;
    data.nonce = null; // clear nonce

    // Register in peer map (replaces any existing connection for this peerId)
    const existing = peers.get(peerId);
    if (existing && existing.ws !== ws) {
      // Close old connection
      try {
        existing.ws.close(4010, "replaced by new connection");
      } catch {
        // ignore
      }
    }
    peers.set(peerId, { peerId, ws, authenticatedAt: now });

    const ack: AuthenticatedMessage = { type: "authenticated" };
    ws.send(JSON.stringify(ack));
  }

  const httpServer = createServer((_req, res) => {
    res.writeHead(200, { "Content-Type": "text/plain" });
    res.end("CCC Relay Server");
  });

  const wss = new WebSocketServer({
    noServer: true,
    maxPayload: MAX_MESSAGE_SIZE,
  });

  httpServer.on("upgrade", (req, socket, head) => {
    const url = new URL(req.url ?? "/", `http://${req.headers.host ?? "localhost"}`);
    if (url.pathname === WS_PATH) {
      wss.handleUpgrade(req, socket, head, (ws) => {
        wss.emit("connection", ws, req);
      });
    } else {
      socket.destroy();
    }
  });

  wss.on("connection", (ws: WebSocket) => {
    const data = getData(ws);

    // Send challenge immediately
    const nonce = generateNonce();
    data.nonce = nonce;
    const challenge: ChallengeMessage = {
      type: "challenge",
      nonce,
      ts: Date.now(),
    };
    ws.send(JSON.stringify(challenge));

    // Auth timeout — close if not authenticated within 10s
    const authTimer = setTimeout(() => {
      if (data.authenticatedAt === null) {
        const err: ErrorMessage = {
          type: "error",
          reason: "auth_timeout",
        };
        ws.send(JSON.stringify(err));
        ws.close(4001, "auth timeout");
      }
    }, AUTH_TIMEOUT_MS);

    ws.on("message", (message: Buffer | ArrayBuffer | Buffer[]) => {
      const data = getData(ws);

      // Pre-auth: expect JSON text auth message
      if (data.authenticatedAt === null) {
        handleAuthMessage(ws, message);
        return;
      }

      // Post-auth: expect binary envelope frames
      // In ws, messages arrive as Buffer by default
      let bytes: Uint8Array;
      if (Buffer.isBuffer(message)) {
        bytes = new Uint8Array(message.buffer, message.byteOffset, message.byteLength);
      } else if (Array.isArray(message)) {
        const combined = Buffer.concat(message);
        bytes = new Uint8Array(combined.buffer, combined.byteOffset, combined.byteLength);
      } else {
        bytes = new Uint8Array(message as ArrayBuffer);
      }

      // Rate limiting
      if (!checkRateLimit(data.peerId!)) {
        const err: ErrorMessage = {
          type: "error",
          reason: "rate_limited",
        };
        ws.send(JSON.stringify(err));
        ws.close(4029, "rate limited");
        return;
      }

      // Extract routing info
      const routing = extractRoutingInfo(bytes);
      if (!routing) {
        const err: ErrorMessage = {
          type: "error",
          reason: "invalid_envelope",
        };
        ws.send(JSON.stringify(err));
        return;
      }

      // Verify sender identity — from field must match authenticated peerId
      if (routing.from !== data.peerId) {
        const err: ErrorMessage = {
          type: "error",
          reason: "sender_mismatch",
        };
        ws.send(JSON.stringify(err));
        return;
      }

      // Find recipient
      const target = peers.get(routing.to);
      if (!target) {
        const err: ErrorMessage = {
          type: "error",
          reason: "peer_offline",
          peerId: routing.to,
        };
        ws.send(JSON.stringify(err));
        return;
      }

      // Forward the ORIGINAL bytes — byte preservation guarantee
      target.ws.send(bytes);
    });

    ws.on("close", () => {
      clearTimeout(authTimer);
      // Remove from peer registry
      if (data.peerId) {
        const entry = peers.get(data.peerId);
        // Only remove if this is the same connection (handles reconnects)
        if (entry && entry.ws === ws) {
          peers.delete(data.peerId);
        }
        // Rate bucket is NOT deleted on disconnect — it self-prunes via the
        // 60s sliding window. This prevents reconnect-to-reset-budget attacks.
      }
    });
  });

  await new Promise<void>((resolve, reject) => {
    httpServer.on("error", reject);
    httpServer.listen(port, hostname, () => resolve());
  });

  // Resolve the actual port (for ephemeral port 0)
  const resolvedPort = (): number => {
    const addr = httpServer.address();
    if (addr && typeof addr === "object") {
      return addr.port;
    }
    return port;
  };

  const server: RelayServer = {
    httpServer,
    wss,
    get port() {
      return resolvedPort();
    },
    stop(force?: boolean) {
      // Close all WebSocket connections
      for (const client of wss.clients) {
        client.close();
      }
      wss.close();
      httpServer.close();
    },
  };

  return server;
}

// --- CLI entry point ---
// In tsx, `import.meta.main` is not available. Use a filename check.
const isMain = process.argv[1] && (
  process.argv[1].endsWith("/relay-server.ts") ||
  process.argv[1].endsWith("\\relay-server.ts")
);

if (isMain) {
  const args = process.argv.slice(2);
  let port = DEFAULT_PORT;

  for (let i = 0; i < args.length; i++) {
    if (args[i] === "--port" && args[i + 1]) {
      const p = parseInt(args[i + 1]!, 10);
      if (!isNaN(p) && p > 0 && p < 65536) {
        port = p;
      }
      i++;
    }
  }

  createRelayServer({ port }).then((server) => {
    console.log(`CCC Relay Server listening on port ${server.port}`);
  });
}
