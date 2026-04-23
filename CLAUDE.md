# CCC (Claude Code Cap)

Secure peer-to-peer protocol library for cross-machine agent communication. TypeScript/Bun. Zero Claude Code coupling.

## What CCC Is

CCC is a **protocol library** — identity, signing, encryption, pairing, and transport. Any TypeScript project can import it. CCT (Claude Code Talk) is its primary consumer, using CCC when messages need to cross machine boundaries securely.

CCC is **not** a messaging system, daemon, or MCP server. It has no pools, no hooks, no session management. That's CCT's job.

## Architecture

```
Identity (ed25519 keypair, base58 peerId)
    ↓
Envelope (signed JSON with JCS canonicalization)
    ↓
Encryption (x25519 key exchange + XSalsa20-Poly1305)
    ↓
Transport (WebSocket direct or via relay)
```

**Dependency direction:** CCT → CCC (never reverse). CCC never imports CCT.

## Commands

```bash
bun test              # Run all tests
bun run typecheck     # TypeScript strict check (tsc --noEmit)
bun run src/cli.ts    # CLI entry point
```

## CLI

```bash
ccc keygen                     # Generate ed25519 + x25519 keypair
ccc whoami                     # Print peerId and key info
ccc pair                       # Start pairing (initiator)
ccc pair <code> --host <ip>    # Join pairing (joiner)
ccc peers                      # List paired peers
ccc peers remove <peerId>      # Remove a peer
ccc relay --port 9999          # Start relay server
ccc status                     # System status
ccc send <peerId> "message"    # Send encrypted message (diagnostic)
```

## File Structure

```
src/
  identity.ts          Ed25519 keypair, base58 peerId, ~/.ccc/ storage
  jcs.ts               RFC 8785 JSON canonicalization (deterministic signing)
  envelope.ts          Envelope schema, creation, serialization
  sign.ts              Sign/verify + Result type
  encrypt.ts           X25519 key exchange, XSalsa20-Poly1305 encrypt/decrypt
  pair.ts              Pairing flow: 5-letter codes, SAS verification
  peers.ts             Known peer storage (~/.ccc/peers/)
  transport.ts         Abstract transport interface
  direct.ts            Direct WebSocket transport (LAN)
  relay-transport.ts   Relay WebSocket transport (cross-network)
  relay-server.ts      Standalone relay server (stateless, challenge-response auth)
  cli.ts               CLI entry point
  index.ts             Public API exports
tests/
  identity.test.ts
  jcs.test.ts
  envelope.test.ts
  sign.test.ts
  encrypt.test.ts
  pair.test.ts
  peers.test.ts
  transport.test.ts
  relay.test.ts
  integration.test.ts
```

## Runtime Directory

```
~/.ccc/                     0700
  identity.key              64 bytes: 32-byte ed25519 seed + 32-byte x25519 secret
  pending_pairs.json        Temporary pairing state (auto-expires)
  peers/                    0700
    {peerId}.json           Per-peer: pubkeys, name, transport hints
```

## Dependencies

Only two external dependencies. No exceptions.

| Package | Size | Purpose |
|---------|------|---------|
| `tweetnacl` | 20KB | Ed25519 sign/verify, X25519 ECDH, XSalsa20-Poly1305 |
| `bs58` | 3KB | Base58 encoding for peer IDs and signatures |

Everything else uses Bun built-ins: `Bun.serve()`, `WebSocket`, `crypto.getRandomValues`.

## Design Decisions

| # | Decision | Rationale |
|---|----------|-----------|
| AD-1 | Library, not daemon | CCT has the broker/MCP server; CCC is just the protocol layer |
| AD-2 | Sign AND encrypt | CAP only signs. CCC encrypts too — relay never sees plaintext |
| AD-3 | Two deps only | tweetnacl (20KB) + bs58 (3KB). No dep sprawl. |
| AD-4 | Raw base58 pubkeys, not did:key | Simpler, shorter. Public key IS the identity. |
| AD-5 | Stateless relay | No database, no accounts. Challenge-response auth. Forward encrypted blobs. |
| AD-6 | 5-letter pairing codes | Proven UX (Signal, AirDrop). CSPRNG, 5-min expiry. |
| AD-7 | Simplified envelope | ~10 fields vs CAP's ~20. CCT adds its own metadata in the body. |
| AD-8 | JCS canonicalization | RFC 8785 subset. Deterministic JSON before signing. |
| AD-9 | Byte preservation | Never re-serialize after signing. Bytes in = bytes verified. |
| AD-10 | Binary WebSocket frames | Not text — avoids UTF-8 re-encoding that breaks signatures |

## Security Invariants

1. **Private keys never leave `~/.ccc/`** — identity.key is 0600, directory is 0700
2. **Nonces are always random** — `nacl.randomBytes(24)`, never sequential, never derived
3. **Encrypt-then-sign** — signature covers encrypted form, not plaintext
4. **Byte preservation** — relay forwards exact bytes, never re-serializes
5. **Relay never decrypts** — it peeks at cleartext routing fields (from/to), body is encrypted
6. **Challenge-response auth on relay** — client signs nonce with ed25519, relay verifies with peerId
7. **SAS verification** — 32-bit short authenticated string, verified out-of-band during pairing
8. **No implicit trust** — every envelope is signed, every signature is verified

## Planning

All planning documents live at `~/omics-os/.planning/ccc/`:

| File | Purpose |
|------|---------|
| `ROADMAP.md` | Architecture decisions, milestones, target file structure |
| `STATE.md` | Live progress tracker — single source of truth |
| `PHASE_0_scaffold.md` | Project init, deps, tsconfig |
| `PHASE_1_identity_envelope_signing.md` | Crypto foundation: identity, JCS, envelopes, signing |
| `PHASE_2_encryption.md` | X25519 + XSalsa20-Poly1305 encryption |
| `PHASE_3_pairing.md` | Pairing flow: codes, SAS, key exchange |
| `PHASE_4_transport_relay.md` | WebSocket transport + relay server |
| `PHASE_5_cli_integration.md` | CLI, public API, end-to-end tests |
| `NEXUS_ORCHESTRATION.md` | Execution plan: 4 waves, agent prompts, quality gates |

## Reference Implementation

CAP (Claude Agent Protocol) at `~/GITHUB/AGENTS/cap/` is the Python reference. CCC ports the good ideas:
- Signed envelopes with JCS canonicalization
- Pairing via short codes + SAS
- Transport adapter abstraction
- Byte preservation guarantee

CCC adds what CAP lacks: message-level encryption, stateless relay, TypeScript/Bun runtime.

## Rules

1. **Two dependencies.** tweetnacl + bs58. If you need something else, find a way without it.
2. **No Claude Code coupling.** CCC never imports from CCT, MCP SDK, or anything session-specific.
3. **Tests use temp directories.** Never touch real `~/.ccc/` in tests.
4. **`bun test && bun run typecheck` must pass** before any commit.
5. **Binary WebSocket frames.** Not text. Byte preservation is load-bearing for signatures.
6. **Integer timestamps.** Unix milliseconds, not ISO strings. Deterministic, no timezone parsing.
7. **Base58 everywhere.** Peer IDs, signatures, nonces, ciphertexts — all base58 encoded in JSON.
