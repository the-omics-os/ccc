/**
 * CCC Envelope — wire format for signed messages.
 *
 * Simplified vs CAP: ~10 fields instead of ~20.
 * CCT handles threading, rooms, roles, task refs.
 * CCC handles: id, from, to, timestamp, body, signature.
 *
 * Design choices:
 * - v: 1 (integer, not "0.2" string)
 * - id: 16-byte random hex (not ULID)
 * - from/to: base58 peer IDs (not did:key)
 * - ts: integer Unix ms (not ISO 8601)
 * - sig.val: base58 encoded (not base64url-nopad)
 */

/** Ed25519 signature attached to a signed envelope. */
export interface Signature {
  alg: "ed25519";
  /** base58-encoded 64-byte ed25519 signature */
  val: string;
}

/** An unsigned CCC envelope. sig is absent before signing. */
export interface Envelope {
  /** CCC protocol version */
  v: 1;
  /** Random 16-byte hex string (128-bit) */
  id: string;
  /** Sender's base58 peer ID */
  from: string;
  /** Recipient's base58 peer ID */
  to: string;
  /** Unix timestamp in milliseconds (integer) */
  ts: number;
  /** Message body (plaintext or encrypted payload reference) */
  body: string;
  /** Signature — absent before signing */
  sig?: Signature;
}

/** A signed CCC envelope. sig is always present. */
export interface SignedEnvelope extends Envelope {
  sig: Signature;
}

/** Encrypted payload embedded in an EncryptedEnvelope. */
export interface EncryptedPayload {
  /** base58(24-byte random nonce) */
  nonce: string;
  /** base58(encrypted bytes) */
  ciphertext: string;
  /** base58(32-byte ephemeral x25519 public key) — present only in ephemeral mode */
  ephemeral?: string;
}

/**
 * An encrypted CCC envelope. Body is replaced by enc (encrypted payload).
 * from/to/ts remain cleartext for routing and ordering.
 * Encrypt-then-sign: sig covers the encrypted form.
 */
export interface EncryptedEnvelope {
  /** CCC protocol version */
  v: 1;
  /** Random 16-byte hex string (128-bit) */
  id: string;
  /** Sender's base58 peer ID (cleartext — needed for routing) */
  from: string;
  /** Recipient's base58 peer ID (cleartext — needed for routing) */
  to: string;
  /** Unix timestamp in milliseconds (cleartext — needed for ordering) */
  ts: number;
  /** Encrypted body payload */
  enc: EncryptedPayload;
  /** Signature — absent before signing, covers encrypted form */
  sig?: Signature;
}

/** A signed encrypted CCC envelope. sig is always present. */
export interface SignedEncryptedEnvelope extends EncryptedEnvelope {
  sig: Signature;
}

/**
 * Generate a random 128-bit hex ID (shared helper).
 */
function randomHexId(): string {
  const idBytes = new Uint8Array(16);
  crypto.getRandomValues(idBytes);
  return Array.from(idBytes)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

/**
 * Create a new unsigned envelope.
 * Generates a random 128-bit id and sets ts to current time.
 */
export function createEnvelope(from: string, to: string, body: string): Envelope {
  return {
    v: 1,
    id: randomHexId(),
    from,
    to,
    ts: Date.now(),
    body,
  };
}

/**
 * Convert an envelope to its canonical dict form for JCS signing.
 * Strips the `sig` field. Strips undefined values.
 * Returns a plain object suitable for canonicalize().
 */
export function envelopeToCanonical(env: Envelope): Record<string, unknown> {
  const result: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(env)) {
    if (key === "sig") continue;
    if (value === undefined) continue;
    result[key] = value;
  }
  return result;
}

/**
 * Serialize a signed envelope to a JSON wire string for transport.
 * Includes all fields including sig.
 */
export function envelopeToWire(env: SignedEnvelope): string {
  return JSON.stringify(env);
}

/**
 * Parse and validate a signed envelope from a JSON wire string.
 * Throws on invalid or missing required fields.
 */
export function envelopeFromWire(wire: string): SignedEnvelope {
  const obj = JSON.parse(wire) as Record<string, unknown>;

  // Required field checks
  if (obj["v"] !== 1) {
    throw new Error(`invalid envelope version: expected 1, got ${String(obj["v"])}`);
  }
  if (typeof obj["id"] !== "string" || obj["id"].length === 0) {
    throw new Error("envelope missing or empty 'id'");
  }
  if (typeof obj["from"] !== "string" || obj["from"].length === 0) {
    throw new Error("envelope missing or empty 'from'");
  }
  if (typeof obj["to"] !== "string" || obj["to"].length === 0) {
    throw new Error("envelope missing or empty 'to'");
  }
  if (typeof obj["ts"] !== "number" || !Number.isInteger(obj["ts"])) {
    throw new Error("envelope 'ts' must be an integer");
  }
  if (typeof obj["body"] !== "string") {
    throw new Error("envelope missing 'body'");
  }

  // Signature validation
  const sig = obj["sig"];
  if (sig === null || sig === undefined || typeof sig !== "object") {
    throw new Error("signed envelope missing 'sig'");
  }
  const sigObj = sig as Record<string, unknown>;
  if (sigObj["alg"] !== "ed25519") {
    throw new Error(`unsupported signature alg: ${String(sigObj["alg"])}`);
  }
  if (typeof sigObj["val"] !== "string" || sigObj["val"].length === 0) {
    throw new Error("signature missing 'val'");
  }

  return {
    v: 1,
    id: obj["id"] as string,
    from: obj["from"] as string,
    to: obj["to"] as string,
    ts: obj["ts"] as number,
    body: obj["body"] as string,
    sig: {
      alg: "ed25519",
      val: sigObj["val"] as string,
    },
  };
}

// --- Encrypted envelope functions ---

/**
 * Create a new unsigned encrypted envelope.
 * Generates a random 128-bit id and sets ts to current time.
 * The enc payload should be produced by encrypt.ts functions.
 */
export function createEncryptedEnvelope(
  from: string,
  to: string,
  enc: EncryptedPayload,
): EncryptedEnvelope {
  return {
    v: 1,
    id: randomHexId(),
    from,
    to,
    ts: Date.now(),
    enc,
  };
}

/**
 * Convert an encrypted envelope to its canonical dict form for JCS signing.
 * Strips the `sig` field. Strips undefined values.
 * Returns a plain object suitable for canonicalize().
 */
export function encryptedEnvelopeToCanonical(
  env: EncryptedEnvelope,
): Record<string, unknown> {
  const result: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(env)) {
    if (key === "sig") continue;
    if (value === undefined) continue;
    // For enc, strip undefined ephemeral to keep canonical form clean
    if (key === "enc") {
      const encObj: Record<string, unknown> = {};
      for (const [ek, ev] of Object.entries(value as EncryptedPayload)) {
        if (ev !== undefined) encObj[ek] = ev;
      }
      result[key] = encObj;
      continue;
    }
    result[key] = value;
  }
  return result;
}

/**
 * Serialize a signed encrypted envelope to a JSON wire string for transport.
 * Includes all fields including sig.
 */
export function encryptedEnvelopeToWire(env: SignedEncryptedEnvelope): string {
  return JSON.stringify(env);
}

/**
 * Parse and validate a signed encrypted envelope from a JSON wire string.
 * Throws on invalid or missing required fields.
 */
export function encryptedEnvelopeFromWire(wire: string): SignedEncryptedEnvelope {
  const obj = JSON.parse(wire) as Record<string, unknown>;

  // Required field checks
  if (obj["v"] !== 1) {
    throw new Error(`invalid envelope version: expected 1, got ${String(obj["v"])}`);
  }
  if (typeof obj["id"] !== "string" || obj["id"].length === 0) {
    throw new Error("envelope missing or empty 'id'");
  }
  if (typeof obj["from"] !== "string" || obj["from"].length === 0) {
    throw new Error("envelope missing or empty 'from'");
  }
  if (typeof obj["to"] !== "string" || obj["to"].length === 0) {
    throw new Error("envelope missing or empty 'to'");
  }
  if (typeof obj["ts"] !== "number" || !Number.isInteger(obj["ts"])) {
    throw new Error("envelope 'ts' must be an integer");
  }

  // Encrypted payload validation
  const enc = obj["enc"];
  if (enc === null || enc === undefined || typeof enc !== "object") {
    throw new Error("encrypted envelope missing 'enc'");
  }
  const encObj = enc as Record<string, unknown>;
  if (typeof encObj["nonce"] !== "string" || encObj["nonce"].length === 0) {
    throw new Error("enc missing 'nonce'");
  }
  if (typeof encObj["ciphertext"] !== "string" || encObj["ciphertext"].length === 0) {
    throw new Error("enc missing 'ciphertext'");
  }

  const encPayload: EncryptedPayload = {
    nonce: encObj["nonce"] as string,
    ciphertext: encObj["ciphertext"] as string,
  };
  if (typeof encObj["ephemeral"] === "string" && encObj["ephemeral"].length > 0) {
    encPayload.ephemeral = encObj["ephemeral"] as string;
  }

  // Signature validation
  const sig = obj["sig"];
  if (sig === null || sig === undefined || typeof sig !== "object") {
    throw new Error("signed envelope missing 'sig'");
  }
  const sigObj = sig as Record<string, unknown>;
  if (sigObj["alg"] !== "ed25519") {
    throw new Error(`unsupported signature alg: ${String(sigObj["alg"])}`);
  }
  if (typeof sigObj["val"] !== "string" || sigObj["val"].length === 0) {
    throw new Error("signature missing 'val'");
  }

  return {
    v: 1,
    id: obj["id"] as string,
    from: obj["from"] as string,
    to: obj["to"] as string,
    ts: obj["ts"] as number,
    enc: encPayload,
    sig: {
      alg: "ed25519",
      val: sigObj["val"] as string,
    },
  };
}
