/**
 * CCC Transport — abstract interface for envelope delivery.
 *
 * Transports carry envelope *bytes* — they MUST NOT re-serialize or
 * mutate the envelope JSON, because signatures depend on byte identity.
 *
 * Transports do not retry. The caller owns retry policy.
 * Transports report errors via errorKind so the caller can decide
 * between backoff, re-route, and give-up.
 *
 * Transports have no knowledge of signing / verification; that's the
 * caller's job.
 */

/** Error classification for transport failures. */
export type ErrorKind =
  | "peer_unreachable"
  | "transient"
  | "transport_down"
  | "invalid_address"
  | "auth_failed";

/** Result of a send() operation. */
export interface TransportResult {
  ok: boolean;
  error?: string;
  errorKind?: ErrorKind;
  /** Transport-level metadata: rtt_ms, ts_sent, etc. */
  meta?: Record<string, unknown>;
}

/** Health snapshot for a transport. */
export interface TransportStatus {
  name: string;
  healthy: boolean;
  /** Epoch milliseconds of last received message. 0 = never. */
  lastSeen: number;
  error?: string;
}

/**
 * Transport-specific addressing info for a peer.
 *
 * direct → { host, port, type: "direct" }
 * relay  → { host, port, type: "relay", relayUrl, peerId }
 */
export interface PeerAddress {
  host: string;
  port: number;
  type: "direct" | "relay";
  /** For relay transport: full relay WebSocket URL (ws://host:port/ccc/v1) */
  relayUrl?: string;
  /** For relay transport: recipient's base58 peerId */
  peerId?: string;
}

/** Handler invoked when raw envelope bytes arrive. */
export type ReceiveHandler = (
  envelopeBytes: Uint8Array,
  meta: Record<string, unknown>,
) => Promise<void>;

/**
 * Abstract transport interface.
 *
 * Lifecycle: constructor → start() → onReceive(handler) → send()/health() → stop()
 *
 * Invariants:
 * - send() MUST NOT mutate envelopeBytes
 * - send() MUST NOT retry — caller handles retry policy
 * - onReceive() handler gets raw bytes — no parsing, no validation
 * - Byte identity: received bytes === sent bytes (no re-encoding)
 */
export interface Transport {
  readonly name: string;

  /** Open sockets / connections. */
  start(): Promise<void>;

  /** Close sockets / connections. */
  stop(): Promise<void>;

  /**
   * Transmit envelope bytes to peer.
   * Does NOT retry; caller handles retry policy.
   * Does NOT mutate envelopeBytes.
   */
  send(envelopeBytes: Uint8Array, peerAddress: PeerAddress): Promise<TransportResult>;

  /**
   * Register inbound handler. Called once after start().
   * Handler receives raw envelope bytes (untrusted — caller must verify)
   * plus transport metadata dict.
   */
  onReceive(handler: ReceiveHandler): void;

  /** Cheap self-check. */
  health(): Promise<TransportStatus>;
}
