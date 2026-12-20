import jsQR from "jsqr";
import { describe, expect, it } from "vitest";
import { QUIET_ZONE, buildQr, checkServiceUrl, encodeQr, isLoopbackHost, qrPath, setupLink, validKey, type QrCode } from "./setup";

const KEY = btoa(String.fromCharCode(...Array.from({ length: 32 }, (_, index) => index)));

describe("checkServiceUrl", () => {
  it("normalises a valid address to origin + path without a trailing slash", () => {
    expect(checkServiceUrl("https://dingo.example.com")).toEqual({ url: "https://dingo.example.com" });
    expect(checkServiceUrl("  https://Dingo.Example.com/a/b//  ")).toEqual({ url: "https://dingo.example.com/a/b" });
    expect(checkServiceUrl("https://[::1]:8443")).toEqual({ url: "https://[::1]:8443" });
  });

  it("allows plain http only for loopback hosts", () => {
    for (const ok of ["http://localhost:8787", "http://127.0.0.1", "http://[::1]:80", "http://admin.localhost"]) {
      expect(checkServiceUrl(ok)).toHaveProperty("url");
    }
    expect(checkServiceUrl("http://dingo.example.com")).toEqual({ error: "sv.urlHttps" });
    expect(checkServiceUrl("http://localhost.example.com")).toEqual({ error: "sv.urlHttps" });
  });

  it.each([
    ["", "sv.urlEmpty"],
    ["   ", "sv.urlEmpty"],
    ["dingo.example.com", "sv.urlBad"],
    ["//dingo.example.com", "sv.urlBad"],
    ["https://", "sv.urlBad"],
    ["ftp://dingo.example.com", "sv.urlScheme"],
    ["javascript:alert(1)", "sv.urlScheme"],
    ["https://user:pw@dingo.example.com", "sv.urlCred"],
    ["https://user@dingo.example.com", "sv.urlCred"],
    ["https://dingo.example.com?x=1", "sv.urlExtra"],
    ["https://dingo.example.com/#top", "sv.urlExtra"],
    ["https://dingo.example.com/?", "sv.urlExtra"],
    ["https://dingo.example.com/#", "sv.urlExtra"],
    [`https://${"a".repeat(2050)}.com`, "sv.urlLong"],
  ])("rejects %j", (raw, error) => {
    expect(checkServiceUrl(raw)).toEqual({ error });
  });

  it("recognises loopback hosts exactly", () => {
    expect(isLoopbackHost("LOCALHOST")).toBe(true);
    expect(isLoopbackHost("127.255.0.9")).toBe(true);
    expect(isLoopbackHost("127.0.0.1.example.com")).toBe(false);
    expect(isLoopbackHost("notlocalhost")).toBe(false);
    expect(isLoopbackHost("")).toBe(false);
  });
});

describe("validKey / setupLink", () => {
  it("accepts only a 32-byte standard-base64 key", () => {
    expect(validKey(KEY)).toBe(true);
    expect(validKey(KEY.slice(0, -1))).toBe(false);
    expect(validKey(`${KEY}A`)).toBe(false);
    expect(validKey("A".repeat(43) + "=")).toBe(true);
    expect(validKey("-".repeat(43) + "=")).toBe(false); // url-safe alphabet is not what the server sends
    expect(validKey(undefined)).toBe(false);
    expect(validKey(42)).toBe(false);
  });

  it("carries nothing but the url and the key, both percent-encoded", () => {
    expect(setupLink("https://dingo.example.com/a", KEY)).toBe(
      `dingo://setup?url=https%3A%2F%2Fdingo.example.com%2Fa&key=${encodeURIComponent(KEY)}`,
    );
    expect(setupLink("https://[::1]:8443", KEY)).toContain("url=https%3A%2F%2F%5B%3A%3A1%5D%3A8443&");
  });
});

/* ── QR code ── */

// Byte capacities at level M, from ISO/IEC 18004 Table 7 (versions 1-40).
const BYTES_M = [14, 26, 42, 62, 84, 106, 122, 152, 180, 213, 251, 287, 331, 362, 412, 450, 504, 560, 624, 666, 711, 779, 857, 911, 997, 1059, 1125, 1190, 1264, 1370, 1452, 1538, 1628, 1722, 1809, 1911, 1989, 2099, 2213, 2331];

/** Lowercase letters force byte mode, avoiding automatic numeric/alphanumeric compaction. */
function filler(n: number, seed: number): string {
  let x = (seed * 2654435761) >>> 0;
  const alphabet = "abcdefghijklmnopqrstuvwxyz";
  let s = "";
  for (let i = 0; i < n; i++) {
    x = (Math.imul(x, 1664525) + 1013904223) >>> 0;
    s += alphabet[(x >>> 24) % alphabet.length];
  }
  return s;
}

/** The modules an SVG path paints dark, read back from its `M x y h w v1 h-w z` runs. */
function painted(code: QrCode) {
  const path = qrPath(code);
  const dark = new Set<string>();
  let runs = 0;
  for (const m of path.matchAll(/M(\d+) (\d+)h(\d+)v1h-\3z/g)) {
    runs++;
    for (let i = 0; i < Number(m[3]); i++) dark.add(`${Number(m[1]) + i - QUIET_ZONE},${Number(m[2]) - QUIET_ZONE}`);
  }
  // Nothing in the path may be anything but those runs.
  expect(path.replace(/M\d+ \d+h\d+v1h-\d+z/g, "")).toBe("");
  return { runs, dark: (x: number, y: number) => dark.has(`${x},${y}`) };
}

// Read the actual SVG runs with a decoder independent of the generator.
function decode(code: QrCode): string | undefined {
  const drawn = painted(code);
  const scale = 5;
  const side = (code.size + QUIET_ZONE * 2) * scale;
  const pixels = new Uint8ClampedArray(side * side * 4).fill(255);
  for (let y = 0; y < code.size; y++) {
    for (let x = 0; x < code.size; x++) {
      if (!drawn.dark(x, y)) continue;
      for (let row = 0; row < scale; row++) {
        const start = ((y + QUIET_ZONE) * scale + row) * side + (x + QUIET_ZONE) * scale;
        for (let i = start; i < start + scale; i++) pixels.fill(0, i * 4, i * 4 + 3);
      }
    }
  }
  return jsQR(pixels, side, side, { inversionAttempts: "dontInvert" })?.data;
}

describe("QR code", () => {
  const links = [
    setupLink("https://dingo.example.com", KEY),
    setupLink("https://dingo.example.com/a/b", KEY),
    setupLink("https://[::1]:8443", KEY),
    setupLink("http://localhost:8787", KEY),
    setupLink(`https://${"a".repeat(60)}.${"b".repeat(60)}.example.com:8443/${"p/".repeat(40)}`, KEY),
    "短",
  ];

  it("is generated locally: the page makes no request and loads no address", async () => {
    const { readFileSync } = await import("node:fs");
    const source = readFileSync(new URL("./setup.ts", import.meta.url), "utf8").replace(/\/\*[\s\S]*?\*\/|\/\/.*$/gm, "");
    expect(source).not.toMatch(/\b(fetch|XMLHttpRequest|WebSocket|sendBeacon|toDataURL|toCanvas|Image)\b/);
    expect(source).not.toMatch(/https?:\/\//);
  });

  it("paints exactly the matrix, as black runs inside a quiet zone", () => {
    for (const text of links) {
      const code = encodeQr(text);
      const drawn = painted(code);
      expect(drawn.runs).toBeGreaterThan(0);
      for (let y = 0; y < code.size; y++) for (let x = 0; x < code.size; x++) expect(drawn.dark(x, y)).toBe(code.dark(x, y));
      const view = buildQr(text);
      expect(view).toMatchObject({ kind: "ok", dim: code.size + QUIET_ZONE * 2, version: code.version });
    }
  });

  it.each(links)("decodes the drawn QR back to its original payload (%#)", (text) => {
    expect(decode(encodeQr(text))).toBe(text);
  });

  it("uses the smallest version that fits, up to version 40, and refuses beyond", () => {
    for (let v = 1; v <= 40; v++) {
      const cap = BYTES_M[v - 1]!;
      expect(encodeQr(filler(cap, v)).version).toBe(v);
      if (v < 40) expect(encodeQr(filler(cap + 1, v)).version).toBe(v + 1);
    }
    expect(encodeQr(filler(2331, 40)).version).toBe(40);
    expect(() => encodeQr(filler(2332, 1))).toThrow();
  });

  it("falls back to a message state instead of throwing", () => {
    expect(buildQr("")).toEqual({ kind: "none" });
    expect(buildQr(filler(3000, 3))).toEqual({ kind: "toolong" });
  });
});
