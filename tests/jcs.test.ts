import { describe, expect, test } from "vitest";
import { canonicalize } from "../src/jcs.ts";

const decode = (bytes: Uint8Array) => new TextDecoder().decode(bytes);

describe("jcs: key sorting", () => {
  test("sorts top-level keys alphabetically", () => {
    const result = decode(canonicalize({ b: 1, a: 2 }));
    expect(result).toBe('{"a":2,"b":1}');
  });

  test("sorts nested object keys recursively", () => {
    const result = decode(canonicalize({ z: { b: 1, a: 2 }, a: 0 }));
    expect(result).toBe('{"a":0,"z":{"a":2,"b":1}}');
  });

  test("deeply nested objects are sorted", () => {
    const result = decode(
      canonicalize({ c: { b: { z: 1, a: 2 } }, a: 0 }),
    );
    expect(result).toBe('{"a":0,"c":{"b":{"a":2,"z":1}}}');
  });

  test("single key object", () => {
    const result = decode(canonicalize({ x: 42 }));
    expect(result).toBe('{"x":42}');
  });

  test("empty object", () => {
    const result = decode(canonicalize({}));
    expect(result).toBe("{}");
  });
});

describe("jcs: compact separators", () => {
  test("no spaces between keys, values, or elements", () => {
    const result = decode(canonicalize({ a: 1, b: 2 }));
    expect(result).not.toContain(": ");
    expect(result).not.toContain(", ");
    expect(result).toBe('{"a":1,"b":2}');
  });
});

describe("jcs: value types", () => {
  test("string values are quoted", () => {
    const result = decode(canonicalize({ name: "hello" }));
    expect(result).toBe('{"name":"hello"}');
  });

  test("integer values are unquoted", () => {
    const result = decode(canonicalize({ count: 42 }));
    expect(result).toBe('{"count":42}');
  });

  test("boolean values serialize correctly", () => {
    const result = decode(canonicalize({ flag: true, off: false }));
    expect(result).toBe('{"flag":true,"off":false}');
  });

  test("null values serialize correctly", () => {
    const result = decode(canonicalize({ empty: null }));
    expect(result).toBe('{"empty":null}');
  });

  test("negative integers work", () => {
    const result = decode(canonicalize({ x: -5 }));
    expect(result).toBe('{"x":-5}');
  });

  test("zero works", () => {
    const result = decode(canonicalize({ x: 0 }));
    expect(result).toBe('{"x":0}');
  });
});

describe("jcs: arrays", () => {
  test("arrays preserve element order", () => {
    const result = decode(canonicalize({ items: [3, 1, 2] }));
    expect(result).toBe('{"items":[3,1,2]}');
  });

  test("arrays of objects sort keys within each object", () => {
    const result = decode(
      canonicalize({ list: [{ b: 2, a: 1 }, { d: 4, c: 3 }] }),
    );
    expect(result).toBe('{"list":[{"a":1,"b":2},{"c":3,"d":4}]}');
  });

  test("empty array", () => {
    const result = decode(canonicalize({ items: [] }));
    expect(result).toBe('{"items":[]}');
  });

  test("nested arrays", () => {
    const result = decode(canonicalize({ m: [[1, 2], [3, 4]] }));
    expect(result).toBe('{"m":[[1,2],[3,4]]}');
  });
});

describe("jcs: float rejection", () => {
  test("rejects top-level float value", () => {
    expect(() => canonicalize({ x: 1.5 })).toThrow("float");
  });

  test("rejects nested float value", () => {
    expect(() => canonicalize({ a: { b: 3.14 } })).toThrow("float");
  });

  test("rejects float in array", () => {
    expect(() => canonicalize({ items: [1, 2.5, 3] })).toThrow("float");
  });

  test("does NOT reject boolean (typeof boolean !== number)", () => {
    expect(() => canonicalize({ flag: true })).not.toThrow();
    expect(() => canonicalize({ flag: false })).not.toThrow();
  });

  test("does NOT reject integer values", () => {
    expect(() => canonicalize({ n: 0, big: 999999999 })).not.toThrow();
  });
});

describe("jcs: unicode strings", () => {
  test("unicode string values pass through", () => {
    const result = decode(canonicalize({ greeting: "éàü" }));
    expect(result).toContain("éàü");
  });

  test("emoji in string values", () => {
    const result = decode(canonicalize({ msg: "🦞" }));
    expect(result).toContain("🦞");
  });
});

describe("jcs: determinism", () => {
  test("same object always produces identical bytes", () => {
    const obj = { z: 1, a: "hello", m: [true, null, 42] };
    const a = canonicalize(obj);
    const b = canonicalize(obj);
    expect(a).toEqual(b);
  });

  test("different insertion orders produce identical bytes", () => {
    const a = canonicalize({ b: 2, a: 1 });
    const b = canonicalize({ a: 1, b: 2 });
    expect(a).toEqual(b);
  });

  test("output is Uint8Array (UTF-8 encoded)", () => {
    const result = canonicalize({ x: 1 });
    expect(result).toBeInstanceOf(Uint8Array);
  });
});
