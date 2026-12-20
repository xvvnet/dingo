import { describe, expect, it } from "vitest";
import { NODE_TYPES } from "./constants";
import { makeTranslate } from "./i18n";
import { newNode, normalize, retypeNode, serialize } from "./model";
import { maskedPayload } from "./preview";
import { proxyRefs, renameProxy } from "./refs";
import type { WireConfig, WireNode } from "./types";
import { base64Bytes, ssKeyError, validate } from "./validate";

const en = makeTranslate(() => "en");
const zh = makeTranslate(() => "zh");
const key = (n: number, ch = "a"): string => btoa(ch.repeat(n));

const msgs = (nodes: unknown[], groups: unknown[] = []): string[] => {
  const cfg = normalize({ nodes, groups });
  return validate(cfg, en).list.map((i) => `${i.field}: ${i.msg}`);
};
const ss = (extra: Record<string, unknown>) => ({ name: "s", type: "ss", server: "1.1.1.1", port: 8388, ...extra });
const web = (type: string, extra: Record<string, unknown> = {}) => ({ name: "w", type, server: "proxy.example.com", port: 8080, ...extra });

describe("protocol labels", () => {
  it("lists the new types with the same name in both languages", () => {
    expect(NODE_TYPES).toEqual(["anytls", "hysteria2", "socks5", "ss", "http", "https"]);
    for (const t of [en, zh]) {
      expect(t("nt.ss")).toBe("Shadowsocks");
      expect(t("nt.http")).toBe("HTTP Proxy");
      expect(t("nt.https")).toBe("HTTPS Proxy");
    }
  });
});

describe("base64 keys", () => {
  it("keeps every SS 2022 key segment out of the hidden preview request", () => {
    const password = [key(16), key(16, "b")].join(":");
    const draft = serialize(normalize({ nodes: [ss({ cipher: "2022-blake3-aes-128-gcm", password })] }));
    const masked = maskedPayload(draft);
    for (const part of password.split(":")) expect(JSON.stringify(masked)).not.toContain(part);
    expect(draft.nodes[0]?.password).toBe(password);
  });

  it("accepts only canonical standard base64", () => {
    expect(base64Bytes(key(16))).toBe(16);
    expect(base64Bytes(key(32))).toBe(32);
    expect(base64Bytes(key(16).replace(/=+$/, ""))).toBe(-1);
    expect(base64Bytes("AAAAAAAAAAAAAAAAAAAAAB==")).toBe(-1); // 末尾多余比特
    expect(base64Bytes("-_-_-_-_-_-_-_-_-_-_-_==")).toBe(-1);
    expect(base64Bytes(` ${key(16)}`)).toBe(-1);
    expect(base64Bytes("")).toBe(-1);
  });

  it("checks SS2022 key length per cipher and allows colon-separated AES keys", () => {
    expect(ssKeyError("2022-blake3-aes-128-gcm", key(16), en)).toBe("");
    expect(ssKeyError("2022-blake3-aes-128-gcm", key(32), en)).toContain("16 bytes");
    expect(ssKeyError("2022-blake3-aes-256-gcm", `${key(32)}:${key(32, "b")}`, en)).toBe("");
    expect(ssKeyError("2022-blake3-aes-256-gcm", `${key(32)}:${key(16)}`, en)).toContain("segment 2");
    expect(ssKeyError("2022-blake3-aes-128-gcm", `${key(16)}:`, en)).toContain("segment 2");
    expect(ssKeyError("2022-blake3-chacha20-poly1305", key(32), en)).toBe("");
    expect(ssKeyError("2022-blake3-chacha20-poly1305", `${key(32)}:${key(32)}`, en)).toContain("colons");
    expect(ssKeyError("aes-256-gcm", "any: password", en)).toBe("");
  });
});

describe("shadowsocks validation", () => {
  it("requires cipher and password and rejects unknown ciphers", () => {
    expect(msgs([ss({})])).toEqual(["cipher: Choose a cipher", "password: Enter a password"]);
    expect(msgs([ss({ cipher: "rc4-md5", password: "x" })])).toEqual(["cipher: Unsupported cipher “rc4-md5”"]);
    expect(msgs([ss({ cipher: "aes-128-gcm", password: "pw", udp: true })])).toEqual([]);
    expect(msgs([ss({ cipher: "chacha20-ietf-poly1305", password: "a:b" })])).toEqual([]);
    expect(zh("v.cipher.required")).not.toBe(en("v.cipher.required"));
  });

  it("validates 2022 keys", () => {
    expect(msgs([ss({ cipher: "2022-blake3-aes-256-gcm", password: key(32) })])).toEqual([]);
    expect(msgs([ss({ cipher: "2022-blake3-aes-256-gcm", password: "plain" })])).toHaveLength(1);
  });
});

describe("http / https validation", () => {
  it("needs username and password together and forbids a colon in the username", () => {
    for (const type of ["http", "https"]) {
      expect(msgs([web(type)])).toEqual([]);
      expect(msgs([web(type, { username: "u", password: "p:with:colon" })])).toEqual([]);
      expect(msgs([web(type, { username: "u" })])).toEqual(["password: Set both username and password, or leave both empty"]);
      expect(msgs([web(type, { password: "p" })])).toEqual(["username: Set both username and password, or leave both empty"]);
      expect(msgs([web(type, { username: "a:b", password: "p" })])).toEqual(["username: Username can’t contain a colon"]);
    }
  });
});

describe("serialization", () => {
  const out = (n: Record<string, unknown>): WireNode => serialize(normalize({ nodes: [n] })).nodes[0]!;

  it("keeps only the fields each protocol owns", () => {
    expect(out(ss({ cipher: " aes-128-gcm ", password: " pw ", udp: true, sni: "x", skipCertVerify: true, username: "u", dialerProxy: " d " }))).toEqual({
      name: "s",
      type: "ss",
      server: "1.1.1.1",
      port: 8388,
      cipher: "aes-128-gcm",
      password: " pw ",
      udp: true,
      dialerProxy: "d",
    });
    expect(out(web("http", { username: " u ", password: "p", udp: true, sni: "x", skipCertVerify: true, cipher: "aes-128-gcm", dialerProxy: "d" }))).toEqual({
      name: "w",
      type: "http",
      server: "proxy.example.com",
      port: 8080,
      username: "u",
      password: "p",
      dialerProxy: "d",
    });
    expect(out(web("https", { skipCertVerify: true, sni: "x", udp: true }))).toEqual({
      name: "w",
      type: "https",
      server: "proxy.example.com",
      port: 8080,
      skipCertVerify: true,
    });
    expect(out(web("anytls", { password: "p", cipher: "aes-128-gcm", skipCertVerify: false, dialerProxy: "d" }))).toEqual({
      name: "w",
      type: "anytls",
      server: "proxy.example.com",
      port: 8080,
      password: "p",
      skipCertVerify: false,
    });
  });

  it("round-trips legacy and new nodes", () => {
    const wire: WireConfig = {
      nodes: [
        { name: "a", type: "anytls", server: "a.example.com", port: 443, password: "p", sni: "a.example.com", udp: true, skipCertVerify: false },
        { name: "b", type: "socks5", server: "b.example.com", port: 1080, username: "u", password: "p", udp: false, dialerProxy: "a" },
        { name: "c", type: "ss", server: "c.example.com", port: 8388, cipher: "2022-blake3-aes-128-gcm", password: key(16), udp: true, dialerProxy: "b" },
        { name: "d", type: "http", server: "d.example.com", port: 8080, username: "u", password: "p", dialerProxy: "c" },
        { name: "e", type: "https", server: "e.example.com", port: 443, skipCertVerify: true, dialerProxy: "d" },
      ],
      groups: [],
      ruleSets: [],
      rules: [],
      fallback: "DIRECT",
      ipv6: false,
    };
    expect(serialize(normalize(wire))).toEqual(wire);
    expect(validate(normalize(wire), en).list).toEqual([]);
  });
});

describe("switching protocol", () => {
  it("creates sensible defaults", () => {
    expect(newNode("ss", "n")).toMatchObject({ type: "ss", port: 8388, cipher: "aes-256-gcm", password: "", udp: true });
    const h = newNode("http", "n");
    expect(h).toMatchObject({ type: "http", port: 8080 });
    expect("udp" in h || "password" in h || "cipher" in h).toBe(false);
    expect(newNode("https", "n").port).toBe(443);
    expect(newNode("socks5", "n")).toMatchObject({ port: 1080, udp: false });
  });

  it("clears fields of the old protocol and secrets that do not carry over", () => {
    const n = normalize({ nodes: [{ name: "n", type: "anytls", server: "s", port: 443, password: "pw", sni: "x", skipCertVerify: true, udp: true }] }).nodes[0]!;
    retypeNode(n, "ss");
    expect(n).toMatchObject({ type: "ss", port: 8388, cipher: "aes-256-gcm", udp: true });
    expect(n.password).toBe("");
    expect(n.sni).toBeUndefined();
    expect(n.skipCertVerify).toBeUndefined();
    n.password = "k";
    n.dialerProxy = "d";
    retypeNode(n, "https");
    expect(n).toMatchObject({ type: "https", port: 443 });
    expect(n.cipher).toBeUndefined();
    expect(n.udp).toBeUndefined();
    expect(n.password).toBeUndefined();
    expect(n.dialerProxy).toBe("d");
    n.username = "u";
    n.password = "p";
    n.skipCertVerify = true;
    retypeNode(n, "http");
    expect(n).toMatchObject({ type: "http", port: 8080, username: "u", password: "p", dialerProxy: "d" });
    expect(n.skipCertVerify).toBeUndefined();
    retypeNode(n, "hysteria2");
    expect(n).toMatchObject({ type: "hysteria2", password: "", udp: true });
    expect(n.username).toBeUndefined();
    expect(n.dialerProxy).toBeUndefined();
  });

  it("keeps a custom port and the shared password between anytls and hysteria2", () => {
    const n = normalize({ nodes: [{ name: "n", type: "anytls", server: "s", port: 9000, password: "pw" }] }).nodes[0]!;
    retypeNode(n, "hysteria2");
    expect(n).toMatchObject({ port: 9000, password: "pw" });
  });
});

describe("dialer proxy", () => {
  const nodes = [
    { name: "a", type: "ss", server: "1.1.1.1", port: 1, cipher: "aes-128-gcm", password: "p", dialerProxy: "b" },
    { name: "b", type: "http", server: "1.1.1.1", port: 1, dialerProxy: "c" },
    { name: "c", type: "https", server: "1.1.1.1", port: 1, dialerProxy: "a" },
  ];

  it("detects cycles and missing / self dialers for the new protocols", () => {
    const cfg = normalize({ nodes });
    const v = validate(cfg, en);
    expect(v.list.map((i) => i.msg)).toEqual(Array(3).fill("Dialer proxy creates a circular reference"));
    expect(msgs([web("http", { dialerProxy: "w" })])).toEqual(["dialerProxy: Can’t point to itself"]);
    expect(msgs([web("https", { dialerProxy: "nope" })])).toEqual(["dialerProxy: Dialer proxy “nope” doesn’t exist"]);
    expect(msgs([web("anytls", { password: "p", dialerProxy: "nope" })])).toEqual([]);
  });

  it("counts and renames references from the new protocols", () => {
    const cfg = normalize({ nodes });
    expect(proxyRefs(cfg, "b").nodes).toBe(1);
    expect(renameProxy(cfg, "c", "z")).toBe(1);
    expect(cfg.nodes[1]?.dialerProxy).toBe("z");
  });
});
