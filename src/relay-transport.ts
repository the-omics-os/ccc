/**
 * CCC RelayTransport — WebSocket client transport via relay server.
 *
 * Connects to a CCC relay server, authenticates via challenge-response,
 * and sends/receives binary envelope frames.
 *
 * Auth flow:
 *   1. Connect to relay WebSocket
 *   2. Receive challenge: { type: "challenge", nonce: "<hex>", ts: <ms> }
 *   3. Sign nonce with ed25519: nacl.sign.detached(nonceBytes, secretKey)
 *   4. Send auth: { type: "auth", peerId: "<base58>", sig: "<base58>" }
 *   5. Receive: { type: "authenticated" }
 *
 * Reconnection: exponential backoff (1s, 2s, 4s, 8s, max 30s).
 * Byte preservation: binary frames forwarded as-is.
 */

import nacl from "tweetnacl";
import bs58 from "bs58";
import WebSocket from "ws";
import type { Identity } from "./identity.ts";
import type {
  Transport,
  TransportResult,
  TransportStatus,
  PeerAddress,
  ReceiveHandler,
} from "./transport.ts";

const AUTH_TIMEOUT_MS = 10_000;
const INITIAL_BACKOFF_MS = 1_000;
const MAX_BACKOFF_MS = 30_000;

export class RelayTransport implements Transport {
  readonly name = "relay-ws";

  private _relayUrl: string;
  private _identity: Identity;
  private _ws: WebSocket | null = null;
  private _handler: ReceiveHandler | null = null;
  private _lastSeen: number = 0;
  private _authenticated: boolean = false;
  private _stopped: boolean = false;
  private _reconnectTimer: ReturnType<typeof setTimeout> | null = null;
  private _backoffMs: number = INITIAL_BACKOFF_MS;
  private _autoReconnect: boolean;
  private _lastRelayError: { reason: string; peerId?: string; ts: number } | null = null;
  private _errorCallback: ((reason: string, peerId?: string) => void) | null = null;

  constructor(options: {
    relayUrl: string;
    identity: Identity;
    autoReconnect?: boolean;
  }) {
    this._relayUrl = options.relayUrl;
    this._identity = options.identity;
    this._autoReconnect = options.autoReconnect ?? true;
  }

  get authenticated(): boolean {
    return this._authenticated;
  }

  /** Most recent error received from the relay (peer_offline, rate_limited, etc.). */
  get lastRelayError(): { reason: string; peerId?: string; ts: number } | null {
    return this._lastRelayError;
  }

  /**
   * Register a callback for relay-level errors (e.g. peer_offline, rate_limited).
   * These errors arrive asynchronously after send() has already returned,
   * because WebSocket is fire-and-forget — there is no request/response
   * correlation at the transport level.
   */
  onRelayError(handler: (reason: string, peerId?: string) => void): void {
    this._errorCallback = handler;
  }

  async start(): Promise<void> {
    if (this._ws) return; // idempotent
    this._stopped = false;
    await this._connect();
  }

  async stop(): Promise<void> {
    this._stopped = true;
    this._authenticated = false;

    if (this._reconnectTimer) {
      clearTimeout(this._reconnectTimer);
      this._reconnectTimer = null;
    }

    if (this._ws) {
      const ws = this._ws;
      this._ws = null;
      ws.close(1000, "client stop");
    }
  }

  onReceive(handler: ReceiveHandler): void {
    this._handler = handler;
  }

  async send(
    envelopeBytes: Uint8Array,
    _peerAddress: PeerAddress,
  ): Promise<TransportResult> {
    if (!this._ws || !this._authenticated) {
      return {
        ok: false,
        error: "relay transport not connected or not authenticated",
        errorKind: "transport_down",
      };
    }

    try {
      this._ws.send(envelopeBytes);
      return {
        ok: true,
        meta: { tsSent: Date.now() },
      };
    } catch (e) {
      return {
        ok: false,
        error: `send failed: ${e instanceof Error ? e.message : String(e)}`,
        errorKind: "transient",
      };
    }
  }

  async health(): Promise<TransportStatus> {
    const healthy =
      this._ws !== null &&
      this._ws.readyState === WebSocket.OPEN &&
      this._authenticated;

    const status: TransportStatus = {
      name: this.name,
      healthy,
      lastSeen: this._lastSeen,
      error: healthy ? undefined : "not connected or not authenticated",
    };

    // Surface the most recent relay error (peer_offline, rate_limited, etc.)
    // so callers can inspect it without registering an onRelayError callback.
    if (this._lastRelayError) {
      (status as TransportStatus & { lastRelayError: { reason: string; peerId?: string; ts: number } }).lastRelayError =
        this._lastRelayError;
    }

    return status;
  }

  /** Connect to relay and perform challenge-response auth. */
  private _connect(): Promise<void> {
    return new Promise<void>((resolve, reject) => {
      let authResolved = false;

      const ws = new WebSocket(this._relayUrl);
      this._ws = ws;

      // Auth timeout
      const authTimer = setTimeout(() => {
        if (!authResolved) {
          authResolved = true;
          reject(new Error("auth timeout"));
          ws.close(4001, "auth timeout");
        }
      }, AUTH_TIMEOUT_MS);

      ws.on("open", () => {
        // Wait for challenge from server
      });

      ws.on("message", (rawData: Buffer | ArrayBuffer | Buffer[]) => {
        // Normalize incoming data
        let data: Buffer;
        if (Buffer.isBuffer(rawData)) {
          data = rawData;
        } else if (Array.isArray(rawData)) {
          data = Buffer.concat(rawData);
        } else {
          data = Buffer.from(rawData as ArrayBuffer);
        }

        // During auth phase, expect text JSON messages
        if (!this._authenticated) {
          const text = data.toString("utf-8");

          let msg: Record<string, unknown>;
          try {
            msg = JSON.parse(text) as Record<string, unknown>;
          } catch {
            return;
          }

          if (msg["type"] === "challenge") {
            // Sign the nonce
            const nonce = msg["nonce"] as string;
            const nonceBytes = new TextEncoder().encode(nonce);
            const sig = nacl.sign.detached(nonceBytes, this._identity.secretKey);

            const authMsg = {
              type: "auth",
              peerId: this._identity.peerId,
              sig: bs58.encode(sig),
            };
            ws.send(JSON.stringify(authMsg));
          } else if (msg["type"] === "authenticated") {
            this._authenticated = true;
            this._backoffMs = INITIAL_BACKOFF_MS; // reset backoff on success
            clearTimeout(authTimer);
            if (!authResolved) {
              authResolved = true;
              resolve();
            }
          } else if (msg["type"] === "error") {
            clearTimeout(authTimer);
            if (!authResolved) {
              authResolved = true;
              reject(new Error(`relay auth error: ${msg["reason"]}`));
            }
          }
          return;
        }

        // Post-auth: binary envelope frames or text error messages
        // Try to parse as JSON text first (relay error messages)
        const text = data.toString("utf-8");
        let isJsonError = false;
        try {
          const msg = JSON.parse(text) as Record<string, unknown>;
          if (msg["type"] === "error") {
            isJsonError = true;
            const reason = (msg["reason"] as string) ?? "unknown";
            const peerId = msg["peerId"] as string | undefined;
            this._lastRelayError = { reason, peerId, ts: Date.now() };
            if (this._errorCallback) {
              this._errorCallback(reason, peerId);
            }
          }
        } catch {
          // not JSON — treat as binary envelope
        }

        if (!isJsonError) {
          // Binary envelope frame
          const bytes = new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
          this._lastSeen = Date.now();
          const meta: Record<string, unknown> = {
            transport: this.name,
            receivedAt: this._lastSeen,
          };
          if (this._handler) {
            this._handler(bytes, meta).catch(() => {
              // Handler errors swallowed
            });
          }
        }
      });

      ws.on("close", () => {
        this._authenticated = false;
        this._ws = null;
        clearTimeout(authTimer);

        if (!authResolved) {
          authResolved = true;
          reject(new Error("connection closed before auth"));
        }

        // Auto-reconnect if not explicitly stopped
        if (!this._stopped && this._autoReconnect) {
          this._scheduleReconnect();
        }
      });

      ws.on("error", () => {
        // Error is typically followed by close, so just clear auth timer
        clearTimeout(authTimer);
        if (!authResolved) {
          authResolved = true;
          reject(new Error("connection error"));
        }
      });
    });
  }

  /** Schedule reconnection with exponential backoff. */
  private _scheduleReconnect(): void {
    if (this._stopped || this._reconnectTimer) return;

    const delay = this._backoffMs;
    this._backoffMs = Math.min(this._backoffMs * 2, MAX_BACKOFF_MS);

    this._reconnectTimer = setTimeout(async () => {
      this._reconnectTimer = null;
      if (this._stopped) return;

      try {
        await this._connect();
      } catch {
        // Connection failed — schedule another attempt
        if (!this._stopped && this._autoReconnect) {
          this._scheduleReconnect();
        }
      }
    }, delay);
  }
}
