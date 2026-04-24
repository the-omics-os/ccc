#!/usr/bin/env tsx
/**
 * CCC CLI — command-line interface for CCC protocol operations.
 *
 * Commands:
 *   keygen [--force]                     Generate ed25519 + x25519 keypair
 *   whoami                                Print peerId and key info
 *   pair                                  Start pairing (initiator)
 *   pair <code> --host <ip> [--port <n>]  Join pairing (joiner)
 *   peers                                 List all paired peers
 *   peers remove <peerId>                 Remove a peer
 *   relay [--port <n>]                    Start relay server
 *   status                                System status
 *   send <peerId> "message"               Send encrypted diagnostic message
 *
 * Environment:
 *   CCC_HOME — Override ~/.ccc/ directory (useful for testing)
 *
 * Exit codes: 0 success, 1 error.
 */

import { existsSync } from "node:fs";
import { join } from "node:path";
import bs58 from "bs58";

import {
  generateIdentity,
  saveIdentity,
  loadIdentity,
} from "./identity.ts";
import {
  generatePairCode,
  isValidPairCode,
  deriveSAS,
  storePendingPair,
  consumePendingPair,
} from "./pair.ts";
import {
  listPeers,
  loadPeer,
  removePeer,
  savePeer,
  getSharedKey,
} from "./peers.ts";
import {
  createEncryptedEnvelope,
  encryptedEnvelopeToWire,
} from "./envelope.ts";
import { sign } from "./sign.ts";
import { encryptBody } from "./encrypt.ts";
import { DirectTransport } from "./direct.ts";
import { createRelayServer } from "./relay-server.ts";

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/** Resolve the CCC home directory. CCC_HOME env var overrides ~/.ccc/. */
function cccHome(): string {
  const env = process.env["CCC_HOME"];
  if (env) return env;
  const home = process.env["HOME"] ?? process.env["USERPROFILE"] ?? ".";
  return join(home, ".ccc");
}

/** Print to stdout with newline. */
function out(msg: string): void {
  process.stdout.write(msg + "\n");
}

/** Print error to stderr with newline. */
function err(msg: string): void {
  process.stderr.write("error: " + msg + "\n");
}

/** Parse argv into a simple structure: command, positional args, flags. */
function parseArgs(argv: string[]): {
  command: string;
  args: string[];
  flags: Record<string, string>;
} {
  // argv: [node/tsx, script, ...userArgs]
  const userArgs = argv.slice(2);
  const command = userArgs[0] ?? "";
  const args: string[] = [];
  const flags: Record<string, string> = {};

  for (let i = 1; i < userArgs.length; i++) {
    const arg = userArgs[i]!;
    if (arg.startsWith("--")) {
      const key = arg.slice(2);
      const next = userArgs[i + 1];
      if (next !== undefined && !next.startsWith("--")) {
        flags[key] = next;
        i++;
      } else {
        flags[key] = "true";
      }
    } else {
      args.push(arg);
    }
  }

  return { command, args, flags };
}

// ---------------------------------------------------------------------------
// Commands
// ---------------------------------------------------------------------------

/** Generate a new ed25519 + x25519 keypair. */
function cmdKeygen(flags: Record<string, string>): number {
  const dir = cccHome();
  const keyPath = join(dir, "identity.key");
  const force = flags["force"] === "true";

  if (existsSync(keyPath) && !force) {
    err("identity already exists at " + keyPath);
    err("use --force to overwrite");
    return 1;
  }

  const identity = generateIdentity();
  saveIdentity(identity, dir);

  out("identity generated");
  out("  peerId: " + identity.peerId);
  out("  keyFile: " + keyPath);
  return 0;
}

/** Print identity info. */
function cmdWhoami(): number {
  const dir = cccHome();
  const keyPath = join(dir, "identity.key");

  if (!existsSync(keyPath)) {
    err("no identity found — run `ccc keygen` first");
    return 1;
  }

  const identity = loadIdentity(dir);
  out("peerId: " + identity.peerId);
  out("boxPublicKey: " + bs58.encode(identity.boxPublicKey));
  out("keyFile: " + keyPath);
  return 0;
}

/** Start pairing as initiator (no code) or join as joiner (with code). */
async function cmdPair(
  args: string[],
  flags: Record<string, string>,
): Promise<number> {
  const dir = cccHome();
  const keyPath = join(dir, "identity.key");

  if (!existsSync(keyPath)) {
    err("no identity found — run `ccc keygen` first");
    return 1;
  }

  const identity = loadIdentity(dir);
  const code = args[0];

  if (!code) {
    // ---------------------------------------------------------------
    // INITIATOR: generate code, start listener, wait for pair_request
    // ---------------------------------------------------------------
    const pairCode = generatePairCode();
    const bindPort = parseInt(flags["port"] ?? "0", 10);

    // Start a direct transport to accept the joiner's connection.
    // Bind to 0.0.0.0 so the listener is reachable from LAN peers.
    const transport = new DirectTransport({ bindPort, bindHost: "0.0.0.0" });
    await transport.start();

    // Store the pending pair for code validation
    const now = Date.now();
    storePendingPair(
      {
        code: pairCode,
        ourPeerId: identity.peerId,
        ourBoxPublicKey: bs58.encode(identity.boxPublicKey),
        host: "0.0.0.0",
        port: transport.port,
        createdAt: now,
        expiresAt: now + 300_000,
      },
      dir,
    );

    out("pairing code: " + pairCode);
    out("listening on port " + transport.port);
    out("waiting for peer... (expires in 5 minutes)");
    out("the joiner should run: ccc pair " + pairCode + " --host <your-ip> --port " + transport.port);

    // Set up receive handler to complete pairing
    transport.onReceive(async (bytes) => {
      try {
        const text = new TextDecoder().decode(bytes);
        const msg = JSON.parse(text) as Record<string, unknown>;

        if (msg["type"] !== "pair_request") return;

        const theirCode = msg["code"] as string;
        const theirPeerId = msg["peerId"] as string;
        const theirBoxPublicKey = msg["boxPublicKey"] as string;
        const theirName = (msg["name"] as string) ?? "peer";
        const theirListenPort = msg["listenPort"] as number | undefined;

        // Validate the pair code — consume so it cannot be reused
        const pending = consumePendingPair(theirCode, dir);
        if (!pending) {
          out("rejected pair_request: invalid or expired code");
          return;
        }

        // Derive SAS — binds both ed25519 and x25519 keys
        const sas = deriveSAS(
          identity.peerId,
          bs58.encode(identity.boxPublicKey),
          theirPeerId,
          theirBoxPublicKey,
        );

        out("SAS verification code: " + sas);
        out("verify this matches on the other side");

        // Build transport hints for the joiner
        const joinerHints: Array<{ type: "direct" | "relay"; host: string; port: number }> = [];
        if (theirListenPort && theirListenPort > 0) {
          // The joiner told us their listen port. We don't know their
          // external IP from here, so store 127.0.0.1 as a default.
          // In a real LAN scenario the IP would come from the WebSocket
          // connection metadata, but DirectTransport doesn't expose that.
          joinerHints.push({ type: "direct", host: "127.0.0.1", port: theirListenPort });
        }

        // Send pair_response back to the joiner
        if (theirListenPort && theirListenPort > 0) {
          const pairResponse = JSON.stringify({
            type: "pair_response",
            peerId: identity.peerId,
            boxPublicKey: bs58.encode(identity.boxPublicKey),
            sas,
          });

          const sendResult = await transport.send(
            new TextEncoder().encode(pairResponse),
            { host: "127.0.0.1", port: theirListenPort, type: "direct" },
          );

          if (!sendResult.ok) {
            out("warning: could not send pair_response to joiner");
          }
        }

        // Save the joiner as a peer with transport hints
        savePeer(
          {
            peerId: theirPeerId,
            boxPublicKey: theirBoxPublicKey,
            name: theirName,
            pairedAt: Date.now(),
            transportHints: joinerHints,
          },
          dir,
        );

        out("peer saved: " + theirPeerId);
        await transport.stop();
        process.exit(0);
      } catch {
        // ignore malformed messages
      }
    });

    // Wait up to 5 minutes
    await new Promise<void>((resolve) => {
      setTimeout(() => {
        out("pairing expired");
        transport.stop().then(resolve);
      }, 300_000);
    });

    return 0;
  }

  // ---------------------------------------------------------------
  // JOINER: validate code, connect to initiator, wait for response
  // ---------------------------------------------------------------
  if (!isValidPairCode(code)) {
    err("invalid pair code: " + code);
    return 1;
  }

  const host = flags["host"];
  const port = flags["port"];

  if (!host) {
    err("--host is required when joining a pairing");
    return 1;
  }

  const portNum = parseInt(port ?? "0", 10);
  if (!portNum || portNum < 1 || portNum > 65535) {
    err("--port must be a valid port number (1-65535)");
    return 1;
  }

  // Start our own DirectTransport so the initiator can send us the response
  const transport = new DirectTransport();
  await transport.start();

  // Promise that resolves when we receive the pair_response
  const responseReceived = new Promise<{
    theirPeerId: string;
    theirBoxPublicKey: string;
    theirSas: string;
  } | null>((resolve) => {
    const timeout = setTimeout(() => {
      resolve(null);
    }, 30_000); // 30s timeout for response

    transport.onReceive(async (bytes) => {
      try {
        const text = new TextDecoder().decode(bytes);
        const msg = JSON.parse(text) as Record<string, unknown>;

        if (msg["type"] === "pair_response") {
          clearTimeout(timeout);
          resolve({
            theirPeerId: msg["peerId"] as string,
            theirBoxPublicKey: msg["boxPublicKey"] as string,
            theirSas: msg["sas"] as string,
          });
        }
      } catch {
        // ignore malformed messages
      }
    });
  });

  // Send pair_request with our listenPort so initiator can respond
  const pairRequest = JSON.stringify({
    type: "pair_request",
    peerId: identity.peerId,
    boxPublicKey: bs58.encode(identity.boxPublicKey),
    name: process.env["USER"] ?? "peer",
    code,
    listenPort: transport.port,
  });

  const sendResult = await transport.send(
    new TextEncoder().encode(pairRequest),
    { host, port: portNum, type: "direct" },
  );

  if (!sendResult.ok) {
    err("failed to connect to initiator: " + (sendResult.error ?? "unknown"));
    await transport.stop();
    return 1;
  }

  out("pair request sent to " + host + ":" + portNum);
  out("waiting for response...");

  // Wait for the initiator's pair_response
  const response = await responseReceived;

  if (!response) {
    err("timed out waiting for pair_response from initiator");
    await transport.stop();
    return 1;
  }

  // Derive SAS locally and verify it matches the one the initiator sent
  const localSas = deriveSAS(
    identity.peerId,
    bs58.encode(identity.boxPublicKey),
    response.theirPeerId,
    response.theirBoxPublicKey,
  );

  if (localSas !== response.theirSas) {
    err("SAS mismatch! Expected " + localSas + " but received " + response.theirSas);
    err("pairing aborted — possible MITM attack");
    await transport.stop();
    return 1;
  }

  out("SAS verification code: " + localSas);
  out("SAS verified — matches initiator");

  // Save the initiator as a peer with transport hints
  savePeer(
    {
      peerId: response.theirPeerId,
      boxPublicKey: response.theirBoxPublicKey,
      name: "peer",
      pairedAt: Date.now(),
      transportHints: [{ type: "direct", host, port: portNum }],
    },
    dir,
  );

  out("peer saved: " + response.theirPeerId);
  await transport.stop();
  return 0;
}

/** List or manage known peers. */
function cmdPeers(
  args: string[],
  _flags: Record<string, string>,
): number {
  const dir = cccHome();
  const subcommand = args[0];

  if (subcommand === "remove") {
    const peerId = args[1];
    if (!peerId) {
      err("usage: ccc peers remove <peerId>");
      return 1;
    }
    const peer = loadPeer(peerId, dir);
    if (!peer) {
      err("peer not found: " + peerId);
      return 1;
    }
    removePeer(peerId, dir);
    out("removed peer: " + peerId);
    return 0;
  }

  // Default: list peers
  const peers = listPeers(dir);
  if (peers.length === 0) {
    out("no peers paired yet");
    return 0;
  }

  out("peers (" + peers.length + "):");
  for (const peer of peers) {
    const pairedDate = new Date(peer.pairedAt).toISOString();
    out("  " + peer.peerId);
    out("    name: " + peer.name);
    out("    paired: " + pairedDate);
    if (peer.transportHints.length > 0) {
      for (const hint of peer.transportHints) {
        out("    transport: " + hint.type + " " + hint.host + ":" + hint.port);
      }
    }
  }
  return 0;
}

/** Start the relay server. */
async function cmdRelay(flags: Record<string, string>): Promise<number> {
  const portStr = flags["port"] ?? "9999";
  const port = parseInt(portStr, 10);

  if (isNaN(port) || port < 1 || port > 65535) {
    err("invalid port: " + portStr);
    return 1;
  }

  const server = await createRelayServer({ port });
  out("CCC Relay Server listening on port " + server.port);
  out("WebSocket endpoint: ws://0.0.0.0:" + server.port + "/ccc/v1");
  out("press ctrl+c to stop");

  // Keep process alive
  // The server keeps the event loop active, no explicit wait needed
  return 0;
}

/** Show system status. */
function cmdStatus(): number {
  const dir = cccHome();
  const keyPath = join(dir, "identity.key");

  out("CCC Status");
  out("  home: " + dir);

  // Identity
  if (existsSync(keyPath)) {
    try {
      const identity = loadIdentity(dir);
      out("  identity: " + identity.peerId);
    } catch (e) {
      out("  identity: ERROR (" + (e instanceof Error ? e.message : String(e)) + ")");
    }
  } else {
    out("  identity: none (run `ccc keygen`)");
  }

  // Peers
  const peers = listPeers(dir);
  out("  peers: " + peers.length);

  return 0;
}

/** Send an encrypted diagnostic message to a peer. */
async function cmdSend(
  args: string[],
  _flags: Record<string, string>,
): Promise<number> {
  const dir = cccHome();

  if (args.length < 2) {
    err("usage: ccc send <peerId> \"message\"");
    return 1;
  }

  const peerId = args[0]!;
  const message = args.slice(1).join(" ");

  // Load identity
  const keyPath = join(dir, "identity.key");
  if (!existsSync(keyPath)) {
    err("no identity found — run `ccc keygen` first");
    return 1;
  }
  const identity = loadIdentity(dir);

  // Load peer
  const peer = loadPeer(peerId, dir);
  if (!peer) {
    err("unknown peer: " + peerId);
    err("run `ccc peers` to see paired peers");
    return 1;
  }

  // Encrypt
  const sharedKey = getSharedKey(identity, peer);
  const enc = encryptBody(message, sharedKey);
  const envelope = createEncryptedEnvelope(identity.peerId, peer.peerId, enc);
  const signed = sign(envelope, identity.secretKey);
  const wireBytes = new TextEncoder().encode(encryptedEnvelopeToWire(signed));

  // Attempt direct transport if transport hints exist
  const directHint = peer.transportHints.find((h) => h.type === "direct");
  if (!directHint) {
    err("no direct transport hint for peer — cannot send");
    err("peer has no known address");
    return 1;
  }

  const transport = new DirectTransport();
  await transport.start();

  const result = await transport.send(wireBytes, {
    host: directHint.host,
    port: directHint.port,
    type: "direct",
  });

  await transport.stop();

  if (!result.ok) {
    err("send failed: " + (result.error ?? "unknown"));
    return 1;
  }

  out("sent " + wireBytes.length + " bytes to " + peerId);
  return 0;
}

/** Print usage information. */
function cmdHelp(): number {
  out("CCC — Claude Code Cap");
  out("");
  out("Usage: ccc <command> [options]");
  out("");
  out("Commands:");
  out("  keygen [--force]                      Generate ed25519 + x25519 keypair");
  out("  whoami                                 Print peerId and key info");
  out("  pair                                   Start pairing (initiator)");
  out("  pair <code> --host <ip> --port <n>     Join pairing (joiner)");
  out("  peers                                  List all paired peers");
  out("  peers remove <peerId>                  Remove a peer");
  out("  relay [--port <n>]                     Start relay server (default: 9999)");
  out("  status                                 System status");
  out("  send <peerId> \"message\"                Send encrypted message to peer");
  out("  help                                   Show this help");
  out("");
  out("Environment:");
  out("  CCC_HOME    Override ~/.ccc/ directory");
  return 0;
}

// ---------------------------------------------------------------------------
// Main
// ---------------------------------------------------------------------------

async function main(): Promise<number> {
  const { command, args, flags } = parseArgs(process.argv);

  switch (command) {
    case "keygen":
      return cmdKeygen(flags);
    case "whoami":
      return cmdWhoami();
    case "pair":
      return await cmdPair(args, flags);
    case "peers":
      return cmdPeers(args, flags);
    case "relay":
      return await cmdRelay(flags);
    case "status":
      return cmdStatus();
    case "send":
      return await cmdSend(args, flags);
    case "help":
    case "--help":
    case "-h":
      return cmdHelp();
    case "":
      return cmdHelp();
    default:
      err("unknown command: " + command);
      out("run `ccc help` for usage");
      return 1;
  }
}

// Run when invoked directly (tsx does not support import.meta.main)
const _isMain = process.argv[1] && (
  process.argv[1].endsWith("/cli.ts") ||
  process.argv[1].endsWith("\\cli.ts")
);

if (_isMain) {
  main()
    .then((code) => {
      // For relay command, don't exit — server keeps running
      if (parseArgs(process.argv).command !== "relay" || code !== 0) {
        process.exit(code);
      }
    })
    .catch((e) => {
      err(e instanceof Error ? e.message : String(e));
      process.exit(1);
    });
}

// Export for testing
export {
  parseArgs,
  cmdKeygen,
  cmdWhoami,
  cmdPeers,
  cmdStatus,
  cmdHelp,
  cccHome,
};
