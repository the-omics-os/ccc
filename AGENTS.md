# CCC — project instructions

Secure peer-to-peer protocol library for cross-machine agent communication: identity, signing, encryption, pairing
and transport. TypeScript/Node, no Claude Code coupling. The public package is `@omicsos/ccc` on npm.

## Commands

```bash
npm test              # vitest
npm run typecheck     # tsc --noEmit
npx tsx src/cli.ts    # CLI entry point
ccc keygen | whoami | peers | status
ccc pair [<code> --host <ip>]
ccc relay --port 9999
ccc send <peerId> "message"    # diagnostic send
```

## Rules

1. Minimal dependencies: `tweetnacl` and `bs58` for crypto and encoding, `ws` for transport. Add nothing else
   without review.
2. No session coupling: CCC never imports CCT, the MCP SDK or anything session-specific.
3. Tests use temporary directories and never touch the real `~/.ccc/`.
4. `npm test` and `npm run typecheck` must pass before a commit.
5. Binary WebSocket frames only. Byte preservation is load-bearing for signatures: never re-serialize after
   signing.
6. Integer timestamps only (Unix milliseconds), never ISO strings.
7. Base58 everywhere in JSON: peer IDs, signatures, nonces and ciphertexts.
8. Encrypt-then-sign, and nonces always from `nacl.randomBytes(24)`.

## Where to read

| Topic | Read |
|---|---|
| Layers, files, runtime directory, dependencies, design decisions AD-1 to AD-10, security invariants | `.os/docs/reference/protocol.md` |
| Package contents and scripts | `package.json` |
