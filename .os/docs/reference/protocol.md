---
kind: reference
owner: cewinharhar
sources: [src/**, tests/**]
verified: 220173e2c764
updated: 2026-12-02
---

# CCC protocol and implementation

CCC is a protocol library for cross-machine agent communication: identity, signing, encryption, pairing and
transport. Any TypeScript project can import it. CCT is its intended consumer (not wired yet) and would use CCC
when messages cross machine boundaries.

CCC is **not** a messaging system, daemon or MCP server. It has no pools, hooks or session management.

## Layers

```
Identity (ed25519 keypair, base58 peerId)
    ↓
Envelope (signed JSON with JCS canonicalization)
    ↓
Encryption (x25519 key exchange + XSalsa20-Poly1305)
    ↓
Transport (WebSocket direct or via relay)
```

Dependency direction is CCT to CCC, never the reverse. CCC never imports CCT.

## Files

```
src/
  identity.ts          Ed25519 keypair, base58 peerId, ~/.ccc/ storage
  jcs.ts               RFC 8785 JSON canonicalization (deterministic signing)
  envelope.ts          Envelope schema, creation, serialization
  sign.ts              Sign/verify plus Result type
  encrypt.ts           X25519 key exchange, XSalsa20-Poly1305 encrypt/decrypt
  pair.ts              Pairing flow: 5-letter codes, SAS verification
  peers.ts             Known peer storage (~/.ccc/peers/)
  transport.ts         Abstract transport interface
  direct.ts            Direct WebSocket transport (LAN)
  relay-transport.ts   Relay WebSocket transport (cross-network)
  relay-server.ts      Standalone relay server (stateless, challenge-response auth)
  cli.ts               CLI entry point
  index.ts             Public API exports
tests/                 identity, jcs, envelope, sign, encrypt, pair, peers, transport,
                       relay, integration
```

## Runtime directory

```
~/.ccc/                     0700
  identity.key              64 bytes: 32-byte ed25519 seed + 32-byte x25519 secret (0600)
  pending_pairs.json        Temporary pairing state (auto-expires)
  peers/                    0700
    {peerId}.json           Per-peer public keys, name, transport hints
```

## Dependencies

Runtime dependencies in `package.json`: `tweetnacl` and `bs58` for crypto and encoding, plus `ws` (WebSocket) and
`tsx` (CLI runner). Add nothing else without review. `tweetnacl` (20KB) covers
Ed25519 sign/verify, X25519 ECDH and XSalsa20-Poly1305; `bs58` (3KB) covers base58 encoding. Everything else uses
Node built-ins (`node:http`, `node:crypto`).

## Design decisions

| # | Decision | Rationale |
|---|----------|-----------|
| AD-1 | Library, not daemon | CCT has the broker and MCP server; CCC is only the protocol layer |
| AD-2 | Sign AND encrypt | CAP only signs; CCC encrypts too, so the relay never sees plaintext |
| AD-3 | Two crypto dependencies only | tweetnacl (20KB) plus bs58 (3KB), no dependency sprawl |
| AD-4 | Raw base58 public keys, not did:key | Simpler and shorter; the public key is the identity |
| AD-5 | Stateless relay | No database, no accounts; challenge-response auth, forward encrypted blobs |
| AD-6 | 5-letter pairing codes | Proven UX (Signal, AirDrop); CSPRNG, 5-minute expiry |
| AD-7 | Simplified envelope | About 10 fields against CAP's 20; CCT adds its metadata in the body |
| AD-8 | JCS canonicalization | RFC 8785 subset; deterministic JSON before signing |
| AD-9 | Byte preservation | Never re-serialize after signing: bytes in, bytes verified |
| AD-10 | Binary WebSocket frames | Not text, which avoids UTF-8 re-encoding that breaks signatures |

## Security invariants

1. **Private keys never leave `~/.ccc/`**: `identity.key` is 0600 and the directory is 0700.
2. **Nonces are always random**: `nacl.randomBytes(24)`, never sequential, never derived.
3. **Encrypt-then-sign**: the signature covers the encrypted form, not the plaintext.
4. **Byte preservation**: the relay forwards exact bytes and never re-serializes.
5. **The relay never decrypts**: it reads only the cleartext routing fields (`from`, `to`); the body is encrypted.
6. **Challenge-response auth on the relay**: the client signs a nonce with ed25519, the relay verifies it against
   the peerId.
7. **SAS verification**: a 32-bit short authenticated string, verified out of band during pairing.
8. **No implicit trust**: every envelope is signed and every signature is verified.

## Reference implementation

CAP (Claude Agent Protocol) is the Python reference. CCC ports signed envelopes with JCS canonicalization, pairing
via short codes plus SAS, the transport adapter abstraction and the byte-preservation guarantee. CCC adds
message-level encryption, a stateless relay and a TypeScript/Node runtime.

## Related projects

CCC is a standalone library. CCT (agent messaging) is its intended consumer; that integration is planned, not
wired. CCC never imports CCT or anything session-specific.
