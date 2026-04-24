/**
 * CCC Sign — envelope signing and verification.
 *
 * Sign: JCS-canonicalize envelope (sans sig) -> ed25519 detached sign -> attach sig.
 * Verify: extract sig -> JCS-canonicalize envelope (sans sig) -> ed25519 detached verify.
 *
 * Supports both plaintext Envelope (body field) and EncryptedEnvelope (enc field).
 * Encrypt-then-sign: EncryptedEnvelope signatures cover the encrypted form.
 *
 * Uses Result type for error handling — no exceptions in protocol code.
 * All crypto via tweetnacl. Signatures are base58-encoded (not base64url).
 */

import nacl from "tweetnacl";
import bs58 from "bs58";
import { canonicalize } from "./jcs.ts";
import { publicKeyFromPeerId } from "./identity.ts";
import type { Envelope, SignedEnvelope, EncryptedEnvelope, SignedEncryptedEnvelope } from "./envelope.ts";
import { envelopeToCanonical, encryptedEnvelopeToCanonical } from "./envelope.ts";

/** Result type for protocol operations. No exceptions. */
export interface Result<T = void> {
  ok: boolean;
  data?: T;
  error?: string;
  errorKind?: string;
}

/**
 * Determine if an envelope is encrypted (has enc field, no body field).
 */
function isEncryptedEnvelope(env: Envelope | EncryptedEnvelope): env is EncryptedEnvelope {
  return "enc" in env && !("body" in env);
}

/**
 * Get the canonical dict for any envelope type, stripping sig and undefined values.
 */
function toCanonical(env: Envelope | EncryptedEnvelope): Record<string, unknown> {
  if (isEncryptedEnvelope(env)) {
    return encryptedEnvelopeToCanonical(env);
  }
  return envelopeToCanonical(env);
}

/**
 * Sign an envelope with the given ed25519 secret key.
 *
 * Works for both Envelope and EncryptedEnvelope:
 * 1. Strip sig, strip undefined -> canonical dict
 * 2. JCS canonicalize -> deterministic UTF-8 bytes
 * 3. nacl.sign.detached -> 64-byte signature
 * 4. Attach sig { alg: "ed25519", val: bs58(signature) }
 *
 * Returns a new signed envelope (does not mutate the input).
 */
export function sign(envelope: Envelope, secretKey: Uint8Array): SignedEnvelope;
export function sign(envelope: EncryptedEnvelope, secretKey: Uint8Array): SignedEncryptedEnvelope;
export function sign(
  envelope: Envelope | EncryptedEnvelope,
  secretKey: Uint8Array,
): SignedEnvelope | SignedEncryptedEnvelope {
  const canonical = toCanonical(envelope);
  const bytes = canonicalize(canonical);
  const signature = nacl.sign.detached(bytes, secretKey);

  return {
    ...envelope,
    sig: {
      alg: "ed25519",
      val: bs58.encode(signature),
    },
  } as SignedEnvelope | SignedEncryptedEnvelope;
}

/**
 * Verify a signed envelope's signature.
 *
 * Works for both SignedEnvelope and SignedEncryptedEnvelope:
 * 1. Check sig exists and alg is ed25519
 * 2. Decode sender's public key from envelope.from (base58 peer ID)
 * 3. Decode signature from sig.val (base58)
 * 4. JCS-canonicalize the envelope (sans sig)
 * 5. nacl.sign.detached.verify
 *
 * Returns Result — never throws.
 */
export function verify(envelope: SignedEnvelope | SignedEncryptedEnvelope): Result {
  // Check signature presence
  if (!envelope.sig) {
    return { ok: false, error: "envelope has no signature", errorKind: "missing_sig" };
  }

  // Check algorithm
  if (envelope.sig.alg !== "ed25519") {
    return {
      ok: false,
      error: `unsupported signature alg: ${envelope.sig.alg}`,
      errorKind: "unsupported_alg",
    };
  }

  // Decode sender public key
  let publicKey: Uint8Array;
  try {
    publicKey = publicKeyFromPeerId(envelope.from);
  } catch (e) {
    return {
      ok: false,
      error: `invalid sender peer ID: ${e instanceof Error ? e.message : String(e)}`,
      errorKind: "invalid_sender",
    };
  }

  // Decode signature
  let sigBytes: Uint8Array;
  try {
    sigBytes = bs58.decode(envelope.sig.val);
  } catch (e) {
    return {
      ok: false,
      error: `signature base58 decode failed: ${e instanceof Error ? e.message : String(e)}`,
      errorKind: "bad_sig_encoding",
    };
  }

  if (sigBytes.length !== 64) {
    return {
      ok: false,
      error: `ed25519 signature must be 64 bytes, got ${sigBytes.length}`,
      errorKind: "bad_sig_length",
    };
  }

  // Canonicalize and verify
  const canonical = toCanonical(envelope);
  const bytes = canonicalize(canonical);
  const valid = nacl.sign.detached.verify(bytes, sigBytes, publicKey);

  if (!valid) {
    return { ok: false, error: "signature does not match envelope", errorKind: "bad_signature" };
  }

  return { ok: true };
}
