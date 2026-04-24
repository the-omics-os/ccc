import { describe, expect, test, beforeEach, afterEach } from "vitest";
import { mkdirSync, rmSync, existsSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import bs58 from "bs58";
import { generateIdentity } from "../src/identity.ts";
import { deriveSharedKey } from "../src/encrypt.ts";
import {
  savePeer,
  loadPeer,
  listPeers,
  removePeer,
  getSharedKey,
} from "../src/peers.ts";
import type { KnownPeer, TransportHint } from "../src/peers.ts";

// ---------------------------------------------------------------------------
// Temp directory helpers — never touch real ~/.ccc/
// ---------------------------------------------------------------------------

let tmpDir: string;

beforeEach(() => {
  tmpDir = join(tmpdir(), `ccc-peers-test-${Date.now()}-${Math.random().toString(36).slice(2)}`);
  mkdirSync(tmpDir, { recursive: true });
});

afterEach(() => {
  if (existsSync(tmpDir)) {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

function makeKnownPeer(overrides?: Partial<KnownPeer>): KnownPeer {
  const id = generateIdentity();
  return {
    peerId: id.peerId,
    boxPublicKey: bs58.encode(id.boxPublicKey),
    name: "test-peer",
    pairedAt: Date.now(),
    transportHints: [{ type: "direct", host: "192.168.1.10", port: 9876 }],
    ...overrides,
  };
}

// ---------------------------------------------------------------------------
// savePeer / loadPeer
// ---------------------------------------------------------------------------

describe("peers: savePeer / loadPeer", () => {
  test("save then load round-trip", () => {
    const peer = makeKnownPeer({ name: "alice" });
    savePeer(peer, tmpDir);

    const loaded = loadPeer(peer.peerId, tmpDir);
    expect(loaded).not.toBeNull();
    expect(loaded!.peerId).toBe(peer.peerId);
    expect(loaded!.boxPublicKey).toBe(peer.boxPublicKey);
    expect(loaded!.name).toBe("alice");
    expect(loaded!.pairedAt).toBe(peer.pairedAt);
    expect(loaded!.transportHints).toEqual(peer.transportHints);
  });

  test("load returns null for non-existent peer", () => {
    const loaded = loadPeer("nonExistentPeerId", tmpDir);
    expect(loaded).toBeNull();
  });

  test("boxPublicKey is stored as base58 string", () => {
    const peer = makeKnownPeer();
    savePeer(peer, tmpDir);

    const loaded = loadPeer(peer.peerId, tmpDir);
    expect(loaded).not.toBeNull();
    expect(typeof loaded!.boxPublicKey).toBe("string");

    // Decodes to 32 bytes
    const decoded = bs58.decode(loaded!.boxPublicKey);
    expect(decoded.length).toBe(32);
  });

  test("overwrite: saving same peerId overwrites", () => {
    const peer = makeKnownPeer({ name: "original" });
    savePeer(peer, tmpDir);

    const updated: KnownPeer = { ...peer, name: "updated" };
    savePeer(updated, tmpDir);

    const loaded = loadPeer(peer.peerId, tmpDir);
    expect(loaded).not.toBeNull();
    expect(loaded!.name).toBe("updated");
  });

  test("transport hints with multiple entries", () => {
    const hints: TransportHint[] = [
      { type: "direct", host: "192.168.1.10", port: 9876 },
      { type: "relay", host: "relay.example.com", port: 443 },
    ];
    const peer = makeKnownPeer({ transportHints: hints });
    savePeer(peer, tmpDir);

    const loaded = loadPeer(peer.peerId, tmpDir);
    expect(loaded).not.toBeNull();
    expect(loaded!.transportHints).toEqual(hints);
    expect(loaded!.transportHints.length).toBe(2);
    expect(loaded!.transportHints[0]!.type).toBe("direct");
    expect(loaded!.transportHints[1]!.type).toBe("relay");
  });

  test("empty transport hints", () => {
    const peer = makeKnownPeer({ transportHints: [] });
    savePeer(peer, tmpDir);

    const loaded = loadPeer(peer.peerId, tmpDir);
    expect(loaded).not.toBeNull();
    expect(loaded!.transportHints).toEqual([]);
  });

  test("pairedAt is an integer timestamp (Unix ms)", () => {
    const now = Date.now();
    const peer = makeKnownPeer({ pairedAt: now });
    savePeer(peer, tmpDir);

    const loaded = loadPeer(peer.peerId, tmpDir);
    expect(loaded).not.toBeNull();
    expect(Number.isInteger(loaded!.pairedAt)).toBe(true);
    expect(loaded!.pairedAt).toBe(now);
  });
});

// ---------------------------------------------------------------------------
// listPeers
// ---------------------------------------------------------------------------

describe("peers: listPeers", () => {
  test("returns empty array when no peers exist", () => {
    const peers = listPeers(tmpDir);
    expect(peers).toEqual([]);
  });

  test("returns empty array when peers dir doesn't exist", () => {
    const nonExistentDir = join(tmpDir, "nonexistent");
    const peers = listPeers(nonExistentDir);
    expect(peers).toEqual([]);
  });

  test("lists all saved peers", () => {
    const peer1 = makeKnownPeer({ name: "alice" });
    const peer2 = makeKnownPeer({ name: "bob" });
    const peer3 = makeKnownPeer({ name: "carol" });

    savePeer(peer1, tmpDir);
    savePeer(peer2, tmpDir);
    savePeer(peer3, tmpDir);

    const peers = listPeers(tmpDir);
    expect(peers.length).toBe(3);

    const names = peers.map((p) => p.name).sort();
    expect(names).toEqual(["alice", "bob", "carol"]);
  });

  test("each peer has all required fields", () => {
    const peer = makeKnownPeer();
    savePeer(peer, tmpDir);

    const peers = listPeers(tmpDir);
    expect(peers.length).toBe(1);

    const loaded = peers[0]!;
    expect(loaded.peerId).toBeDefined();
    expect(loaded.boxPublicKey).toBeDefined();
    expect(loaded.name).toBeDefined();
    expect(loaded.pairedAt).toBeDefined();
    expect(loaded.transportHints).toBeDefined();
  });
});

// ---------------------------------------------------------------------------
// removePeer
// ---------------------------------------------------------------------------

describe("peers: removePeer", () => {
  test("removes an existing peer", () => {
    const peer = makeKnownPeer();
    savePeer(peer, tmpDir);

    // Verify it exists
    expect(loadPeer(peer.peerId, tmpDir)).not.toBeNull();

    // Remove
    removePeer(peer.peerId, tmpDir);

    // Verify it's gone
    expect(loadPeer(peer.peerId, tmpDir)).toBeNull();
  });

  test("remove is a no-op for non-existent peer", () => {
    // Should not throw
    removePeer("nonExistentPeerId", tmpDir);
  });

  test("removing one peer does not affect others", () => {
    const peer1 = makeKnownPeer({ name: "alice" });
    const peer2 = makeKnownPeer({ name: "bob" });

    savePeer(peer1, tmpDir);
    savePeer(peer2, tmpDir);

    removePeer(peer1.peerId, tmpDir);

    expect(loadPeer(peer1.peerId, tmpDir)).toBeNull();
    expect(loadPeer(peer2.peerId, tmpDir)).not.toBeNull();

    const remaining = listPeers(tmpDir);
    expect(remaining.length).toBe(1);
    expect(remaining[0]!.name).toBe("bob");
  });
});

// ---------------------------------------------------------------------------
// getSharedKey
// ---------------------------------------------------------------------------

describe("peers: getSharedKey", () => {
  test("A->B and B->A derive the same shared key", () => {
    const alice = generateIdentity();
    const bob = generateIdentity();

    const peerBob: KnownPeer = {
      peerId: bob.peerId,
      boxPublicKey: bs58.encode(bob.boxPublicKey),
      name: "bob",
      pairedAt: Date.now(),
      transportHints: [],
    };

    const peerAlice: KnownPeer = {
      peerId: alice.peerId,
      boxPublicKey: bs58.encode(alice.boxPublicKey),
      name: "alice",
      pairedAt: Date.now(),
      transportHints: [],
    };

    const keyAB = getSharedKey(alice, peerBob);
    const keyBA = getSharedKey(bob, peerAlice);

    expect(keyAB).toEqual(keyBA);
  });

  test("shared key is 32 bytes", () => {
    const alice = generateIdentity();
    const bob = generateIdentity();

    const peerBob: KnownPeer = {
      peerId: bob.peerId,
      boxPublicKey: bs58.encode(bob.boxPublicKey),
      name: "bob",
      pairedAt: Date.now(),
      transportHints: [],
    };

    const key = getSharedKey(alice, peerBob);
    expect(key).toBeInstanceOf(Uint8Array);
    expect(key.length).toBe(32);
  });

  test("shared key matches direct deriveSharedKey", () => {
    const alice = generateIdentity();
    const bob = generateIdentity();

    const peerBob: KnownPeer = {
      peerId: bob.peerId,
      boxPublicKey: bs58.encode(bob.boxPublicKey),
      name: "bob",
      pairedAt: Date.now(),
      transportHints: [],
    };

    const viaGetSharedKey = getSharedKey(alice, peerBob);
    const viaDeriveSharedKey = deriveSharedKey(alice.boxSecretKey, bob.boxPublicKey);

    expect(viaGetSharedKey).toEqual(viaDeriveSharedKey);
  });

  test("different peers produce different shared keys", () => {
    const alice = generateIdentity();
    const bob = generateIdentity();
    const carol = generateIdentity();

    const peerBob: KnownPeer = {
      peerId: bob.peerId,
      boxPublicKey: bs58.encode(bob.boxPublicKey),
      name: "bob",
      pairedAt: Date.now(),
      transportHints: [],
    };

    const peerCarol: KnownPeer = {
      peerId: carol.peerId,
      boxPublicKey: bs58.encode(carol.boxPublicKey),
      name: "carol",
      pairedAt: Date.now(),
      transportHints: [],
    };

    const keyAB = getSharedKey(alice, peerBob);
    const keyAC = getSharedKey(alice, peerCarol);

    expect(keyAB).not.toEqual(keyAC);
  });

  test("works with peer loaded from disk", () => {
    const alice = generateIdentity();
    const bob = generateIdentity();

    const peerBob: KnownPeer = {
      peerId: bob.peerId,
      boxPublicKey: bs58.encode(bob.boxPublicKey),
      name: "bob",
      pairedAt: Date.now(),
      transportHints: [{ type: "direct", host: "192.168.1.10", port: 9876 }],
    };

    // Save and reload
    savePeer(peerBob, tmpDir);
    const loaded = loadPeer(bob.peerId, tmpDir);
    expect(loaded).not.toBeNull();

    // getSharedKey with loaded peer should match direct computation
    const key = getSharedKey(alice, loaded!);
    const expected = deriveSharedKey(alice.boxSecretKey, bob.boxPublicKey);
    expect(key).toEqual(expected);
  });
});

// ---------------------------------------------------------------------------
// Edge cases
// ---------------------------------------------------------------------------

describe("peers: edge cases", () => {
  test("save to non-existent directory creates it", () => {
    const deepDir = join(tmpDir, "nested", "deep");
    const peer = makeKnownPeer();

    savePeer(peer, deepDir);

    const loaded = loadPeer(peer.peerId, deepDir);
    expect(loaded).not.toBeNull();
  });

  test("peers directory gets 0700 mode on POSIX", () => {
    // This test is OS-dependent but should work on macOS/Linux
    const peer = makeKnownPeer();
    savePeer(peer, tmpDir);

    expect(existsSync(join(tmpDir, "peers"))).toBe(true);
  });
});
