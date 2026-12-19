// Offline check of the admin page's setup QR code: `node admin/qr.test.mjs` (Node 18+).
//
// The encoder is the inline `<script id="qr-encoder">` block of admin/index.html, run here exactly as the page
// runs it. Its output is drawn to PNG files and decoded by Apple's Vision framework (admin/qr-decode.swift, macOS,
// no network, no packages); every decoded payload must equal the text that was encoded. Without `swift` the
// decoding part is skipped and says so; set QR_REQUIRE_DECODE=1 to make that a failure.

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import vm from "node:vm";
import zlib from "node:zlib";

const here = dirname(fileURLToPath(import.meta.url));
const html = readFileSync(join(here, "index.html"), "utf8");

const block = /<script id="qr-encoder">\n([\s\S]*?)<\/script>/.exec(html);
assert.ok(block, "admin/index.html has the inline qr-encoder script");
const context = { window: {} };
vm.runInNewContext(block[1], context);
const { encode } = context.window.DingoQR;

// The page must stay offline and inside its content security policy.
assert.ok(!/https?:\/\//.test(block[1].replace(/\/\*[\s\S]*?\*\//g, "")), "the encoder names no address");
assert.ok(!/\b(fetch|XMLHttpRequest|WebSocket|sendBeacon|import\(|eval\(|new Function)\b/.test(block[1]), "the encoder makes no request and runs no string");
assert.ok(/img-src 'self' data:/.test(readFileSync(join(here, "../server/src/admin.rs"), "utf8")), "the admin CSP is still the strict one");

// The page's own drawing code (`qrSvg`), run against a stand-in `document`, so what is decoded below is the
// path the page would put on screen rather than the matrix it came from.
const drawing = /\nfunction qrSvg\(code, label\) \{[\s\S]*?\n\}\n/.exec(html);
assert.ok(drawing, "admin/index.html has qrSvg");
const el = (tag) => ({ tag, attrs: {}, kids: [], setAttribute(k, v) { this.attrs[k] = String(v); }, appendChild(c) { this.kids.push(c); } });
const draw = vm.runInNewContext(`${drawing[0]}; qrSvg`, { document: { createElementNS: (_ns, tag) => el(tag) } });
/** The modules the page's SVG paints dark, read back from its path (`M x y h w v1 h-w z` runs). */
function painted(code) {
  const svg = draw(code, "label");
  assert.equal(svg.attrs.role, "img");
  assert.equal(svg.attrs["aria-label"], "label");
  const path = svg.kids.find((k) => k.tag === "path").attrs;
  assert.equal(svg.attrs.viewBox, `0 0 ${code.size + 8} ${code.size + 8}`);
  assert.ok(path.d.length > 0 && path.fill === "#000" && svg.kids[0].attrs.fill === "#fff", "black modules on a white quiet zone");
  const dark = new Set();
  for (const m of path.d.matchAll(/M(\d+) (\d+)h(\d+)v1h-\3z/g)) for (let i = 0; i < +m[3]; i++) dark.add(`${+m[1] + i - 4},${+m[2] - 4}`);
  return { size: code.size, dark: (x, y) => dark.has(`${x},${y}`) };
}

const link = (url, key) => `dingo://setup?url=${encodeURIComponent(url)}&key=${encodeURIComponent(key)}`;
const KEY = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";

/** Payloads of every version from 1 to 40, at the edges of each version's capacity, plus the real shapes. */
function cases() {
  const out = [
    link("https://dingo.example.com", KEY),
    link("https://dingo.example.com/a/b", KEY),
    link("https://[::1]:8443", KEY),
    link("http://localhost:8787", KEY),
    link(`https://${"a".repeat(60)}.${"b".repeat(60)}.example.com:8443/${"p/".repeat(40)}`, KEY),
    "短",
    "",
  ];
  for (let v = 1; v <= 40; v++) {
    const cap = capacity(v);
    for (const n of new Set([Math.max(1, cap - 1), cap])) out.push(synthetic(n, v));
  }
  out.push(synthetic(2331, 99));
  return out;
}
// Byte capacities at level M, from ISO/IEC 18004 Table 7 (versions 1-40).
const BYTES_M = [14, 26, 42, 62, 84, 106, 122, 152, 180, 213, 251, 287, 331, 362, 412, 450, 504, 560, 624, 666, 711, 779, 857, 911, 997, 1059, 1125, 1190, 1264, 1370, 1452, 1538, 1628, 1722, 1809, 1911, 1989, 2099, 2213, 2331];
const capacity = (v) => BYTES_M[v - 1];
function synthetic(n, seed) {
  let x = seed * 2654435761 >>> 0, s = "";
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=:%?&-_.~";
  for (let i = 0; i < n; i++) { x = (x * 1664525 + 1013904223) >>> 0; s += alphabet[(x >>> 24) % alphabet.length]; }
  return s;
}

// Structure: the smallest version that fits, and a refusal beyond the largest.
for (let v = 1; v <= 40; v++) {
  assert.equal(encode(synthetic(capacity(v), v)).version, v, `${capacity(v)} bytes fit version ${v} and no smaller`);
  if (v < 40) assert.equal(encode(synthetic(capacity(v) + 1, v)).version, v + 1, `one more byte needs version ${v + 1}`);
}
assert.throws(() => encode(synthetic(2332, 1)), { name: "RangeError" });

// A PNG of one code: 8 pixels a module, a 4-module white quiet zone, black on white.
function png(code) {
  const scale = code.size > 120 ? 6 : 10, quiet = 4, dim = (code.size + quiet * 2) * scale;
  const rows = [];
  for (let y = 0; y < dim; y++) {
    const row = Buffer.alloc(dim + 1, 255);
    row[0] = 0;
    for (let x = 0; x < dim; x++) {
      const mx = Math.floor(x / scale) - quiet, my = Math.floor(y / scale) - quiet;
      if (code.dark(mx, my)) row[x + 1] = 0;
    }
    rows.push(row);
  }
  const crcTable = Array.from({ length: 256 }, (_, n) => { let c = n; for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1; return c >>> 0; });
  const crc = (buf) => { let c = 0xffffffff; for (const b of buf) c = crcTable[(c ^ b) & 255] ^ (c >>> 8); return (c ^ 0xffffffff) >>> 0; };
  const chunk = (type, data) => {
    const body = Buffer.concat([Buffer.from(type), data]), len = Buffer.alloc(4), sum = Buffer.alloc(4);
    len.writeUInt32BE(data.length); sum.writeUInt32BE(crc(body));
    return Buffer.concat([len, body, sum]);
  };
  const head = Buffer.alloc(13);
  head.writeUInt32BE(dim, 0); head.writeUInt32BE(dim, 4); head[8] = 8; head[9] = 0;
  return Buffer.concat([Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]), chunk("IHDR", head), chunk("IDAT", zlib.deflateSync(Buffer.concat(rows))), chunk("IEND", Buffer.alloc(0))]);
}

const texts = cases().filter((t) => t !== "");
let decoded = 0;
const haveSwift = (() => { try { execFileSync("swift", ["--version"], { stdio: "ignore" }); return process.platform === "darwin"; } catch { return false; } })();
if (!haveSwift) {
  assert.ok(!process.env.QR_REQUIRE_DECODE, "decoding needs swift on macOS");
  console.log(`structure ok (${texts.length} payloads); SKIPPED decoding: needs swift on macOS`);
} else {
  const dir = mkdtempSync(join(tmpdir(), "dingo-qr-"));
  try {
    const files = texts.map((text, i) => {
      const file = join(dir, `${String(i).padStart(3, "0")}.png`);
      const code = encode(text);
      const drawn = painted(code);
      for (let y = 0; y < code.size; y++) for (let x = 0; x < code.size; x++) assert.equal(drawn.dark(x, y), code.dark(x, y), "the drawing paints exactly the matrix");
      writeFileSync(file, png(drawn));
      return file;
    });
    const out = execFileSync("swift", [join(here, "qr-decode.swift"), ...files], { encoding: "utf8", maxBuffer: 1 << 26, timeout: 600000 });
    const results = out.trim().split("\n").map((l) => JSON.parse(l));
    assert.equal(results.length, texts.length);
    results.forEach((r, i) => {
      assert.equal(r.file, files[i]);
      assert.equal(r.payload, texts[i], `payload ${i} (${texts[i].length} chars, version ${encode(texts[i]).version}) decodes to itself`);
      decoded++;
    });
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
  console.log(`ok: ${decoded} payloads (versions 1-40) encoded, drawn and decoded back identically`);
}
