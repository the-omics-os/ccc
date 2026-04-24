/**
 * CCC — Claude Code Cap
 * Secure peer-to-peer agent communication protocol.
 *
 * Public API exports will be added as each phase is implemented.
 */

export const VERSION = "0.1.0";

// Phase 1: Identity + Envelope + Signing
export {
  generateIdentity,
  saveIdentity,
  loadIdentity,
  peerIdFromPublicKey,
  publicKeyFromPeerId,
} from "./identity.ts";
export type { Identity } from "./identity.ts";

export { canonicalize } from "./jcs.ts";

export {
  createEnvelope,
  envelopeToCanonical,
  envelopeToWire,
  envelopeFromWire,
  createEncryptedEnvelope,
  encryptedEnvelopeToCanonical,
  encryptedEnvelopeToWire,
  encryptedEnvelopeFromWire,
} from "./envelope.ts";
export type {
  Envelope,
  SignedEnvelope,
  Signature,
  EncryptedPayload,
  EncryptedEnvelope,
  SignedEncryptedEnvelope,
} from "./envelope.ts";

export { sign, verify } from "./sign.ts";
export type { Result } from "./sign.ts";

// Phase 2: Encryption + Key Exchange
export {
  deriveSharedKey,
  encryptBody,
  decryptBody,
  encryptBodyEphemeral,
  decryptBodyEphemeral,
} from "./encrypt.ts";

// Phase 3: Pairing + Peers
export {
  PAIR_ALPHABET,
  PAIR_CODE_LENGTH,
  PAIR_EXPIRY_MS,
  generatePairCode,
  isValidPairCode,
  deriveSAS,
  storePendingPair,
  lookupPendingPair,
  consumePendingPair,
} from "./pair.ts";
export type { PendingPair } from "./pair.ts";

export {
  savePeer,
  loadPeer,
  listPeers,
  removePeer,
  getSharedKey,
} from "./peers.ts";
export type { KnownPeer, TransportHint } from "./peers.ts";

// Phase 4: Transport + Relay
export type {
  ErrorKind,
  TransportResult,
  TransportStatus,
  PeerAddress,
  ReceiveHandler,
  Transport,
} from "./transport.ts";

export { DirectTransport } from "./direct.ts";
export { RelayTransport } from "./relay-transport.ts";
export { createRelayServer, extractRoutingInfo } from "./relay-server.ts";
export type {
  ChallengeMessage,
  AuthMessage,
  AuthenticatedMessage,
  ErrorMessage,
  RelayMessage,
  RelayServer,
} from "./relay-server.ts";
