/**
 * CCC DirectTransport — peer-to-peer WebSocket transport for LAN.
 *
 * Server: node:http + ws.WebSocketServer on /ccc/v1
 * Inbound: on message → call receive handler with raw Uint8Array
 * Outbound: new ws.WebSocket → send binary frame → close
 *
 * Wire format:
 *   - One envelope per WebSocket binary frame
 *   - Binary (Uint8Array), not text — avoids UTF-8 re-encoding issues
 *   - No framing protocol — one frame = one envelope
 *
 * Byte preservation: adapter NEVER parses, decodes, or re-encodes bytes.
 * Byte identity is load-bearing for signature verification.
 */

import { createServer, type Server as HttpServer } from "node:http";
import { WebSocketServer, WebSocket } from "ws";
import type {
  Transport,
  TransportResult,
  TransportStatus,
  PeerAddress,
  ReceiveHandler,
} from "./transport.ts";

const WS_PATH = "/ccc/v1";
const CONNECT_TIMEOUT_MS = 5_000;

export class DirectTransport implements Transport {
  readonly name = "direct-ws";

  private _bindHost: string;
  private _bindPort: number;
  private _httpServer: HttpServer | null = null;
  private _wss: WebSocketServer | null = null;
  private _handler: ReceiveHandler | null = null;
  private _lastSeen: number = 0;

  constructor(options: { bindHost?: string; bindPort?: number } = {}) {
    this._bindHost = options.bindHost ?? "127.0.0.1";
    this._bindPort = options.bindPort ?? 0; // 0 = OS assigns ephemeral port
  }

  /** The actual port the server is listening on (after start). */
  get port(): number {
    if (this._httpServer) {
      const addr = this._httpServer.address();
      if (addr && typeof addr === "object") {
        return addr.port;
      }
    }
    return this._bindPort;
  }

  async start(): Promise<void> {
    if (this._httpServer) return; // idempotent

    const self = this;
    const httpServer = createServer((_req, res) => {
      res.writeHead(404);
      res.end("Not Found");
    });

    const wss = new WebSocketServer({ noServer: true });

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

    wss.on("connection", (ws) => {
      ws.on("message", (data: Buffer | ArrayBuffer | Buffer[]) => {
        // Accept both binary and text frames. AD-10 mandates binary for
        // envelope delivery (byte preservation is load-bearing for sigs),
        // but control messages — e.g. pair_request JSON during pairing —
        // arrive as text. The transport layer doesn't distinguish; it
        // normalises everything to Uint8Array and lets the caller decide.
        let bytes: Uint8Array;
        if (Buffer.isBuffer(data)) {
          // Buffer is a Uint8Array subclass in Node — wrap to plain Uint8Array
          bytes = new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
        } else if (data instanceof ArrayBuffer) {
          bytes = new Uint8Array(data);
        } else if (Array.isArray(data)) {
          // Buffer[] from fragmented frames — concatenate
          bytes = new Uint8Array(Buffer.concat(data));
        } else if (typeof data === "string") {
          bytes = new TextEncoder().encode(data);
        } else {
          bytes = new Uint8Array(data as ArrayBuffer);
        }

        self._lastSeen = Date.now();
        const meta: Record<string, unknown> = {
          transport: self.name,
          receivedAt: self._lastSeen,
        };
        if (self._handler) {
          // Fire-and-forget — we don't block the WS event loop
          self._handler(bytes, meta).catch(() => {
            // Handler errors are swallowed — caller should handle
          });
        }
      });
    });

    await new Promise<void>((resolve, reject) => {
      httpServer.on("error", reject);
      httpServer.listen(this._bindPort, this._bindHost, () => {
        resolve();
      });
    });

    this._httpServer = httpServer;
    this._wss = wss;
  }

  async stop(): Promise<void> {
    if (!this._httpServer) return; // idempotent

    const httpServer = this._httpServer;
    const wss = this._wss;
    this._httpServer = null;
    this._wss = null;

    // Close all WebSocket connections
    if (wss) {
      for (const client of wss.clients) {
        client.close();
      }
      wss.close();
    }

    await new Promise<void>((resolve) => {
      httpServer.close(() => resolve());
    });
  }

  onReceive(handler: ReceiveHandler): void {
    this._handler = handler;
  }

  async send(
    envelopeBytes: Uint8Array,
    peerAddress: PeerAddress,
  ): Promise<TransportResult> {
    if (!this._httpServer) {
      return {
        ok: false,
        error: "direct-ws transport not started",
        errorKind: "transport_down",
      };
    }

    if (!peerAddress.host || peerAddress.port == null) {
      return {
        ok: false,
        error: "peer address missing host or port",
        errorKind: "invalid_address",
      };
    }

    const uri = `ws://${peerAddress.host}:${peerAddress.port}${WS_PATH}`;
    const tsSent = Date.now();
    const started = performance.now();

    return new Promise<TransportResult>((resolve) => {
      let resolved = false;
      const finish = (result: TransportResult) => {
        if (resolved) return;
        resolved = true;
        resolve(result);
      };

      // Timeout guard
      const timer = setTimeout(() => {
        finish({
          ok: false,
          error: `connect to ${peerAddress.host}:${peerAddress.port} timed out`,
          errorKind: "peer_unreachable",
          meta: { tsSent, host: peerAddress.host, port: peerAddress.port },
        });
      }, CONNECT_TIMEOUT_MS);

      try {
        const ws = new WebSocket(uri);

        ws.on("open", () => {
          // Send as binary frame — byte preservation guarantee
          ws.send(envelopeBytes);
          ws.close();
        });

        ws.on("close", () => {
          clearTimeout(timer);
          const rttMs = Math.round(performance.now() - started);
          finish({
            ok: true,
            meta: {
              rttMs,
              tsSent,
              host: peerAddress.host,
              port: peerAddress.port,
            },
          });
        });

        ws.on("error", () => {
          clearTimeout(timer);
          finish({
            ok: false,
            error: `peer ${peerAddress.host}:${peerAddress.port} unreachable`,
            errorKind: "peer_unreachable",
            meta: { tsSent, host: peerAddress.host, port: peerAddress.port },
          });
        });
      } catch (e) {
        clearTimeout(timer);
        finish({
          ok: false,
          error: `failed to connect: ${e instanceof Error ? e.message : String(e)}`,
          errorKind: "transient",
          meta: { tsSent, host: peerAddress.host, port: peerAddress.port },
        });
      }
    });
  }

  async health(): Promise<TransportStatus> {
    const running = this._httpServer !== null;
    return {
      name: this.name,
      healthy: running,
      lastSeen: this._lastSeen,
      error: running ? undefined : "server not started",
    };
  }
}
