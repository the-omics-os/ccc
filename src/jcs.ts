/**
 * CCC JCS — RFC 8785 JSON Canonicalization Scheme (subset).
 *
 * Scope limits (matching CAP's approach):
 * - Object keys are ASCII. UTF-16 code unit sort equals byte sort for ASCII.
 * - Numeric values are integers only. Floats are rejected.
 * - Strings are emitted as literal UTF-8 per JCS.
 * - Compact separators: "," between elements, ":" between key and value.
 * - Keys sorted lexicographically (JS default string sort).
 *
 * Output is deterministic UTF-8 bytes suitable for signing.
 */

const encoder = new TextEncoder();

/**
 * Produce deterministic UTF-8 byte serialization per RFC 8785 subset.
 * Rejects float values. Sorts object keys recursively. Compact separators.
 */
export function canonicalize(obj: Record<string, unknown>): Uint8Array {
  rejectFloats(obj);
  return encoder.encode(stableStringify(obj));
}

/**
 * Stable JSON stringifier: sorts object keys recursively, compact separators.
 * Arrays preserve order. Primitives use standard JSON.stringify.
 */
function stableStringify(val: unknown): string {
  if (val === null || val === undefined) {
    return JSON.stringify(val);
  }
  if (typeof val === "boolean" || typeof val === "number" || typeof val === "string") {
    return JSON.stringify(val);
  }
  if (Array.isArray(val)) {
    return "[" + val.map(stableStringify).join(",") + "]";
  }
  if (typeof val === "object") {
    const obj = val as Record<string, unknown>;
    const keys = Object.keys(obj).sort();
    const pairs = keys.map(
      (k) => JSON.stringify(k) + ":" + stableStringify(obj[k]),
    );
    return "{" + pairs.join(",") + "}";
  }
  // Fallback — should not reach here for valid envelope data
  return JSON.stringify(val);
}

/**
 * Recursively reject float values.
 * Booleans are not floats (typeof true !== "number").
 * Integers pass (Number.isInteger(42) === true).
 */
function rejectFloats(val: unknown): void {
  if (typeof val === "boolean") return;
  if (typeof val === "number") {
    if (!Number.isInteger(val)) {
      throw new Error(
        `CCC JCS subset disallows float values (got ${val}); use integers`,
      );
    }
    return;
  }
  if (Array.isArray(val)) {
    for (const item of val) {
      rejectFloats(item);
    }
    return;
  }
  if (val !== null && typeof val === "object") {
    for (const v of Object.values(val as Record<string, unknown>)) {
      rejectFloats(v);
    }
  }
}
