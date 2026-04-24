# CCC: Bun → Node Migration Handoff

## Context

All three sister projects (CCT, CCC, CCP) are migrating from Bun to Node.js + tsx. Bun has been causing CPU-spinning processes and instability. This handoff covers the CCC-specific migration.

Docs and config (package.json, tsconfig.json, CLAUDE.md, ROADMAP.md) are already updated. What remains is **source code migration**.

## What Changed Already

- `package.json`: `@types/bun` → `@types/node` + `tsx` + `vitest`, scripts use `npx tsx` / `vitest run`
- `tsconfig.json`: `"types": ["bun-types"]` → `"types": ["node"]`
- `CLAUDE.md`: all `bun` commands → `npm`/`npx tsx`

## What You Must Change

### 1. All 11 test files — `bun:test` → `vitest`

Every file in `tests/` imports from `"bun:test"`. Replace with vitest:

```typescript
// Before
import { describe, expect, test, beforeEach, afterEach } from "bun:test";

// After
import { describe, expect, test, beforeEach, afterEach } from "vitest";
```

Files:
- `tests/smoke.test.ts`
- `tests/identity.test.ts`
- `tests/jcs.test.ts`
- `tests/envelope.test.ts`
- `tests/sign.test.ts`
- `tests/encrypt.test.ts`
- `tests/pair.test.ts`
- `tests/peers.test.ts`
- `tests/transport.test.ts`
- `tests/relay.test.ts`
- `tests/integration.test.ts`

The test API is identical (describe, it/test, expect, beforeEach, afterEach). No logic changes needed.

### 2. `src/direct.ts` — `Bun.serve()` → `ws` WebSocket server

Replace Bun's built-in WebSocket server with the `ws` npm package:

```typescript
// Before
import type { ServerWebSocket } from "bun";
this._server = Bun.serve<undefined>({ ... websocket: { ... } });

// After
import { WebSocketServer, WebSocket } from "ws";
import { createServer } from "node:http";

const httpServer = createServer();
const wss = new WebSocketServer({ server: httpServer, path: "/ccc/v1" });
wss.on("connection", (ws) => { ws.on("message", (data) => { ... }); });
httpServer.listen(port, host);
```

For the client side (sending):
```typescript
// Before: Bun's native WebSocket (same as browser API)
const ws = new WebSocket(`ws://${host}:${port}/ccc/v1`);

// After: ws package
import WebSocket from "ws";
const ws = new WebSocket(`ws://${host}:${port}/ccc/v1`);
```

Key: messages must stay as **binary** (Buffer/Uint8Array). Byte preservation is load-bearing for signature verification.

### 3. `src/relay-server.ts` — `Bun.serve()` → `ws` WebSocket server

Same pattern as direct.ts:

```typescript
// Before
type RelayServerWebSocket = import("bun").ServerWebSocket<RelayWSData>;
const server = Bun.serve<RelayWSData>({ ... });

// After
import { WebSocketServer, WebSocket as WS } from "ws";
import { createServer } from "node:http";
```

The relay server also needs to handle the HTTP upgrade path `/ccc/v1` and manage per-connection state (peerId, auth status). With `ws`, attach data to the socket object or use a WeakMap.

### 4. `src/cli.ts` — Shebang + argv

```typescript
// Before
#!/usr/bin/env bun
// Uses Bun.argv (same as process.argv)

// After
#!/usr/bin/env tsx
// Uses process.argv (identical format)
```

### 5. Add `ws` as dependency

The `ws` package is NOT yet in package.json dependencies. Add it:

```bash
npm install ws
npm install -D @types/ws
```

Update package.json `dependencies` to include `"ws": "^8.0.0"` and `devDependencies` to include `"@types/ws": "^8.0.0"`.

### 6. Create `vitest.config.ts` (if needed)

Vitest should work out of the box for this project, but if needed:

```typescript
import { defineConfig } from "vitest/config";
export default defineConfig({
  test: {
    globals: false,
    testTimeout: 30000,
  },
});
```

## Verification

After all changes:

```bash
npm install          # install new deps
npm test             # vitest run — all 228 tests must pass
npm run typecheck    # tsc --noEmit — must be clean
npx tsx src/cli.ts whoami  # CLI works
```

## What NOT to Change

- **Crypto code** (`identity.ts`, `sign.ts`, `encrypt.ts`, `jcs.ts`, `envelope.ts`) — pure tweetnacl + bs58, no Bun APIs. Leave untouched.
- **Pairing/peers** (`pair.ts`, `peers.ts`) — use Node `fs` already (via tweetnacl). Should work as-is.
- **Transport interface** (`transport.ts`) — pure types, no runtime. Leave untouched.
- **relay-transport.ts** — uses browser-standard `WebSocket` client. If it uses `new WebSocket()`, it needs `import WebSocket from "ws"` for Node. Check.

## Risk

The only tricky part is WebSocket server migration in `direct.ts` and `relay-server.ts`. Bun's `Bun.serve()` has a different WebSocket API than `ws`:

| Bun | ws |
|-----|-----|
| `ws.send(data)` | `ws.send(data)` (same) |
| `ws.data` (attached state) | Use `WeakMap` or extend `ws` |
| `server.upgrade(req, { data })` | Handled by `wss.on("connection")` |
| Binary frames default | Set `ws.binaryType = "nodebuffer"` |

Test byte preservation carefully after migration — signatures depend on it.
