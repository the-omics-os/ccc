/**
 * CCC Encrypt — X25519 key exchange + XSalsa20-Poly1305 encryption.
 *
 * Two modes:
 * 1. Shared key (paired peers): nacl.box.before() + nacl.secretbox
 * 2. Ephemeral (forward secrecy): fresh nacl.box.keyPair() per message
 *
 * All nonces are random 24 bytes — never sequential, never derived.
 * Encoded fields (nonce, ciphertext, ephemeral pubkey) are base58.
 */

import nacl from "tweetnacl";
import bs58 from "bs58";
import type { Result } from "./sign.ts";
import type { EncryptedPayload } from "./envelope.ts";

const encoder = new TextEncoder();
const decoder = new TextDecoder();

/**
 * Derive a shared secret for peer-to-peer encryption.
 * Uses nacl.box.before() (X25519 ECDH + HSalsa20) to produce a 32-byte key.
 * The result is symmetric: deriveSharedKey(A.secret, B.public) === deriveSharedKey(B.secret, A.public).
 */
export function deriveSharedKey(
  ourBoxSecretKey: Uint8Array,
  theirBoxPublicKey: Uint8Array,
): Uint8Array {
  return nacl.box.before(theirBoxPublicKey, ourBoxSecretKey);
}

/**
 * Encrypt a plaintext string using a precomputed shared key.
 * Uses nacl.secretbox (XSalsa20-Poly1305) with a random 24-byte nonce.
 */
export function encryptBody(
  plaintext: string,
  sharedKey: Uint8Array,
): EncryptedPayload {
  const nonce = nacl.randomBytes(24);
  const messageBytes = encoder.encode(plaintext);
  const ciphertext = nacl.secretbox(messageBytes, nonce, sharedKey);

  return {
    nonce: bs58.encode(nonce),
    ciphertext: bs58.encode(ciphertext),
  };
}

/**
 * Decrypt an encrypted payload using a precomputed shared key.
 * Returns Result — never throws on crypto failure.
 */
export function decryptBody(
  payload: EncryptedPayload,
  sharedKey: Uint8Array,
): Result<string> {
  let nonce: Uint8Array;
  let ciphertext: Uint8Array;

  try {
    nonce = bs58.decode(payload.nonce);
  } catch (e) {
    return {
      ok: false,
      error: `nonce base58 decode failed: ${e instanceof Error ? e.message : String(e)}`,
      errorKind: "bad_nonce_encoding",
    };
  }

  if (nonce.length !== 24) {
    return {
      ok: false,
      error: `nonce must be 24 bytes, got ${nonce.length}`,
      errorKind: "bad_nonce_length",
    };
  }

  try {
    ciphertext = bs58.decode(payload.ciphertext);
  } catch (e) {
    return {
      ok: false,
      error: `ciphertext base58 decode failed: ${e instanceof Error ? e.message : String(e)}`,
      errorKind: "bad_ciphertext_encoding",
    };
  }

  const plainBytes = nacl.secretbox.open(ciphertext, nonce, sharedKey);
  if (plainBytes === null) {
    return {
      ok: false,
      error: "decryption failed: authentication tag mismatch",
      errorKind: "decrypt_failed",
    };
  }

  return {
    ok: true,
    data: decoder.decode(plainBytes),
  };
}

/**
 * Encrypt with an ephemeral x25519 keypair for forward secrecy.
 * Generates a fresh keypair per call. The ephemeral secret key is
 * discarded after encryption — only the public key is included in the payload.
 *
 * Uses nacl.box() (X25519 ECDH + XSalsa20-Poly1305) directly.
 */
export function encryptBodyEphemeral(
  plaintext: string,
  theirBoxPublicKey: Uint8Array,
): EncryptedPayload {
  const ephKp = nacl.box.keyPair();
  const nonce = nacl.randomBytes(24);
  const messageBytes = encoder.encode(plaintext);
  const ciphertext = nacl.box(
    messageBytes,
    nonce,
    theirBoxPublicKey,
    ephKp.secretKey,
  );

  // Ephemeral secret key is discarded here (goes out of scope)
  return {
    nonce: bs58.encode(nonce),
    ciphertext: bs58.encode(ciphertext),
    ephemeral: bs58.encode(ephKp.publicKey),
  };
}

/**
 * Decrypt a payload encrypted with an ephemeral key.
 * The sender's ephemeral public key is in payload.ephemeral.
 * Returns Result — never throws on crypto failure.
 */
export function decryptBodyEphemeral(
  payload: EncryptedPayload,
  ourBoxSecretKey: Uint8Array,
): Result<string> {
  if (!payload.ephemeral) {
    return {
      ok: false,
      error: "payload missing ephemeral public key",
      errorKind: "missing_ephemeral",
    };
  }

  let nonce: Uint8Array;
  let ciphertext: Uint8Array;
  let ephemeralPubKey: Uint8Array;

  try {
    nonce = bs58.decode(payload.nonce);
  } catch (e) {
    return {
      ok: false,
      error: `nonce base58 decode failed: ${e instanceof Error ? e.message : String(e)}`,
      errorKind: "bad_nonce_encoding",
    };
  }

  if (nonce.length !== 24) {
    return {
      ok: false,
      error: `nonce must be 24 bytes, got ${nonce.length}`,
      errorKind: "bad_nonce_length",
    };
  }

  try {
    ciphertext = bs58.decode(payload.ciphertext);
  } catch (e) {
    return {
      ok: false,
      error: `ciphertext base58 decode failed: ${e instanceof Error ? e.message : String(e)}`,
      errorKind: "bad_ciphertext_encoding",
    };
  }

  try {
    ephemeralPubKey = bs58.decode(payload.ephemeral);
  } catch (e) {
    return {
      ok: false,
      error: `ephemeral key base58 decode failed: ${e instanceof Error ? e.message : String(e)}`,
      errorKind: "bad_ephemeral_encoding",
    };
  }

  if (ephemeralPubKey.length !== 32) {
    return {
      ok: false,
      error: `ephemeral key must be 32 bytes, got ${ephemeralPubKey.length}`,
      errorKind: "bad_ephemeral_length",
    };
  }

  const plainBytes = nacl.box.open(
    ciphertext,
    nonce,
    ephemeralPubKey,
    ourBoxSecretKey,
  );

  if (plainBytes === null) {
    return {
      ok: false,
      error: "decryption failed: authentication tag mismatch",
      errorKind: "decrypt_failed",
    };
  }

  return {
    ok: true,
    data: decoder.decode(plainBytes),
  };
}
