import { describe, expect, it } from "vitest";
import { dropDraft, readDraft, writeDraft } from "./draft";
import { DRAFT_KEY, RULE_TYPES } from "./constants";
import { buildTargets, cleanDevices, deployModel, deviceStatus, pollDelay } from "./deploy";
import { makeTranslate } from "./i18n";
import { editCopy, normalize, serialize } from "./model";
import { clearProxyRefs, clearSetRefs, proxyRefs, refTotal, renameProxy, renameSet, setRefs } from "./refs";
import type { EditConfig, WireConfig } from "./types";
import { ROOT_ID } from "./types";
import { isAsn, isDomainPattern, isHttpUrl, isHostname, isIPv6, nameError, payloadLineError, validate } from "./validate";

const en = makeTranslate(() => "en");
const zh = makeTranslate(() => "zh");

const sample = (): WireConfig => ({
  nodes: [
    { name: "hk", type: "anytls", server: "hk.example.com", port: 443, password: "secret", udp: true },
    { name: "relay", type: "socks5", server: "10.0.0.1", port: 1080, dialerProxy: "hk", udp: false },
  ],
  groups: [{ name: "auto", type: "url-test", proxies: ["hk", "relay"], url: "https://www.gstatic.com/generate_204", interval: 300 }],
  ruleSets: [{ name: "ads", behavior: "domain", type: "inline", payload: ["+.ads.example.com"] }],
  rules: [
    { type: "RULE-SET", value: "ads", target: "REJECT", noResolve: true },
    { type: "DOMAIN-SUFFIX", value: "example.com", target: "auto" },
  ],
  fallback: "DIRECT",
  ipv6: false,
});

describe("model", () => {
  it("round-trips a valid configuration without changing it", () => {
    const wire = sample();
    expect(serialize(normalize(wire))).toEqual(wire);
  });

  it("drops fields that do not apply to the node type and keeps the secret verbatim", () => {
    const edit = normalize({
      nodes: [
        { name: " a ", type: "anytls", server: " s ", port: "443", password: " pw ", username: "u", dialerProxy: "x", skipCertVerify: true, sni: " " },
        { name: "b", type: "socks5", server: "s", port: 1080, sni: "x", skipCertVerify: true, username: "u", password: "p" },
      ],
    });
    const [a, b] = serialize(edit).nodes;
    expect(a).toEqual({ name: "a", type: "anytls", server: "s", port: 443, password: " pw ", skipCertVerify: true });
    expect(b).toEqual({ name: "b", type: "socks5", server: "s", port: 1080, username: "u", password: "p" });
  });

  it("normalizes missing and null fields like the server contract", () => {
    const edit = normalize({ nodes: null, groups: [{ proxies: null }], fallback: "", ipv6: "yes" });
    expect(edit.nodes).toEqual([]);
    expect(edit.groups[0]).toMatchObject({ type: "fallback", proxies: [], interval: 0 });
    expect(edit.fallback).toBe("DIRECT");
    expect(edit.ipv6).toBe(false);
  });

  it("offers standalone destination ASN rules and preserves no-resolve", () => {
    expect(RULE_TYPES).toContain("IP-ASN");
    const rule = { type: "IP-ASN", value: "13335", target: "DIRECT", noResolve: true };
    const draft = normalize({ rules: [rule] });
    expect(validate(draft, en).list).toEqual([]);
    expect(serialize(draft).rules).toEqual([rule]);
    const invalid = normalize({ rules: [{ ...rule, value: "AS13335" }] });
    expect(validate(invalid, en).list.map((issue) => issue.field)).toEqual(["value"]);
  });

  it("only sends noResolve for rule types that support it", () => {
    const wire = serialize(normalize({ rules: [{ type: "DOMAIN", value: "a.com", target: "DIRECT", noResolve: true }, { type: "GEOIP", value: "CN", target: "DIRECT", noResolve: true }] }));
    expect(wire.rules[0]).toEqual({ type: "DOMAIN", value: "a.com", target: "DIRECT" });
    expect(wire.rules[1]?.noResolve).toBe(true);
  });

  it("gives every copy fresh ids", () => {
    const a = editCopy(sample());
    const b = editCopy(sample());
    expect(new Set([...a.nodes, ...b.nodes].map((n) => n.id)).size).toBe(4);
  });
});

describe("validate", () => {
  it("accepts the sample configuration", () => {
    expect(validate(normalize(sample()), en).list).toEqual([]);
  });

  it("locates every problem by object id and field and counts them per tab", () => {
    const wire = sample();
    wire.nodes[0] = { name: "hk", type: "anytls", server: "bad host", port: 70000 };
    wire.groups[0] = { name: "hk", type: "fallback", proxies: [], url: "ftp://x", interval: 0 };
    wire.rules[1] = { type: "DOMAIN", value: "", target: "nope" };
    wire.fallback = "nowhere";
    const cfg = normalize(wire);
    const v = validate(cfg, en);
    const fields = (id: string) => (v.by.get(id) ?? []).map((i) => i.field).sort();
    expect(fields(cfg.nodes[0]!.id)).toEqual(["name", "password", "port", "server"]);
    expect(fields(cfg.groups[0]!.id)).toEqual(["interval", "name", "proxies", "url"]);
    expect(fields(cfg.rules[1]!.id)).toEqual(["target", "value"]);
    expect(fields(ROOT_ID)).toEqual(["fallback"]);
    expect(v.tabs).toEqual({ nodes: 4, groups: 4, sets: 0, rules: 3 });
  });

  it("reports dialer and member cycles but not self references twice", () => {
    const cfg = normalize({
      nodes: [{ name: "a", type: "socks5", server: "1.1.1.1", port: 1080, dialerProxy: "g" }],
      groups: [{ name: "g", type: "fallback", proxies: ["a"], url: "http://x.test", interval: 5 }],
    });
    const v = validate(cfg, en);
    expect(v.by.get(cfg.nodes[0]!.id)?.map((i) => i.msg)).toEqual(["Dialer proxy creates a circular reference"]);
    expect(v.by.get(cfg.groups[0]!.id)?.map((i) => i.msg)).toEqual(["Members form a circular reference"]);
    const self = normalize({ groups: [{ name: "g", type: "fallback", proxies: ["g"], url: "http://x.test", interval: 5 }] });
    expect(validate(self, en).by.get(self.groups[0]!.id)?.map((i) => i.msg)).toEqual(["Can’t include itself"]);
  });

  it("flags duplicate names across nodes and groups but not across rule sets", () => {
    const cfg = normalize({
      nodes: [{ name: "x", type: "socks5", server: "1.1.1.1", port: 1 }],
      groups: [{ name: "X ", type: "fallback", proxies: ["x"], url: "http://a.test", interval: 5 }],
      ruleSets: [{ name: "x", behavior: "domain", type: "inline", payload: ["a.com"] }],
    });
    const v = validate(cfg, en);
    expect(v.by.get(cfg.nodes[0]!.id)).toBeUndefined();
    expect(v.by.get(cfg.groups[0]!.id)).toBeUndefined();
    const dup = normalize({
      nodes: [{ name: "x", type: "socks5", server: "1.1.1.1", port: 1 }],
      groups: [{ name: "x", type: "fallback", proxies: ["x"], url: "http://a.test", interval: 5 }],
    });
    expect(validate(dup, en).list.filter((i) => i.msg === "Duplicate name")).toHaveLength(2);
  });

  it("validates rule-set payloads per behavior and reports the first bad line", () => {
    const cfg = normalize({
      ruleSets: [
        { name: "d", behavior: "domain", type: "inline", payload: ["good.com", "bad domain", "+.also.-bad"] },
        { name: "c", behavior: "classical", type: "inline", payload: ["DOMAIN,a.com", "IP-CIDR,10.0.0.0/8,no-resolve", "DOMAIN,a.com,no-resolve"] },
        { name: "m", behavior: "classical", type: "http", url: "https://a.test/r.mrs", interval: 10, format: "mrs" },
      ],
    });
    const v = validate(cfg, en);
    expect(v.by.get(cfg.ruleSets[0]!.id)?.[0]?.msg).toContain("Line 2");
    expect(v.by.get(cfg.ruleSets[0]!.id)?.[0]?.msg).toContain("(1 more invalid)");
    expect(v.by.get(cfg.ruleSets[1]!.id)?.[0]?.msg).toContain("Line 3");
    expect(v.by.get(cfg.ruleSets[2]!.id)?.map((i) => i.field)).toEqual(["format"]);
  });

  it("follows the server contract for names, hosts and URLs", () => {
    expect(nameError("DIRECT", en)).toContain("reserved");
    expect(nameError("pass-rule", en)).toContain("reserved");
    expect(nameError("a,b", en)).toContain("commas");
    expect(nameError("x".repeat(128), en)).toBe("");
    expect(nameError("x".repeat(129), en)).toContain("128");
    expect(isHostname("例子.com")).toBe(false);
    expect(isHostname("a_b.example.com")).toBe(true);
    expect(isIPv6("fd00::1")).toBe(true);
    expect(isIPv6("1:2:3:4:5:6:7:8:9")).toBe(false);
    expect(isHttpUrl("https://example.com:8443/path?q=1")).toBe(true);
    expect(isHttpUrl("HTTPS://example.com")).toBe(false);
    expect(isHttpUrl("https://user@example.com")).toBe(false);
    expect(isHttpUrl("https://[fd00::1]:80/")).toBe(true);
    expect(isHttpUrl("https://example.com:0")).toBe(false);
    expect(isDomainPattern("*.example.com")).toBe(true);
    expect(isDomainPattern("a..b")).toBe(false);
    expect(payloadLineError("classical", "DST-PORT,80-90/443", en)).toBe("");
    expect(payloadLineError("classical", "NETWORK,icmp", en)).not.toBe("");
  });

  it("validates IP-ASN classical entries: one line, decimal 1..4294967295, optional no-resolve", () => {
    const ok = ["IP-ASN,013335", "IP-ASN,13335", "IP-ASN,13335,no-resolve", "ip-asn, 1 , NO-RESOLVE", "IP-ASN,4294967295"];
    for (const line of ok) expect(payloadLineError("classical", line, en), line).toBe("");
    const bad = ["IP-ASN", "IP-ASN,", "IP-ASN,0", "IP-ASN,4294967296", "IP-ASN,AS13335", "IP-ASN,-1", "IP-ASN,+1", "IP-ASN,1.5", "IP-ASN,0x10", "IP-ASN,000", "IP-ASN,1e3", "IP-ASN,１２３", "IP-ASN,13335,resolve", "IP-ASN,13335,no-resolve,x", "IP-ASN,1 2"];
    for (const line of bad) expect(payloadLineError("classical", line, en), line).not.toBe("");
    expect(payloadLineError("classical", "IP-ASN,4294967296", en)).toContain("4294967295");
    expect(payloadLineError("classical", "IP-ASN,0", zh)).toContain("AS 号");
    expect(payloadLineError("classical", "IP-ASN,x", en)).not.toBe(payloadLineError("classical", "IP-ASN,x", zh));
    expect(isAsn("13335")).toBe(true);
    expect(isAsn("04")).toBe(true);
    /* 域名 / IP 段行为里它仍然不是合法内容 */
    expect(payloadLineError("domain", "IP-ASN,13335", en)).not.toBe("");
    expect(payloadLineError("ipcidr", "IP-ASN,13335", en)).not.toBe("");
  });

  it("accepts IP-ASN inside an inline classical rule set but rejects it in mrs/domain sets", () => {
    const cfg = normalize({
      ruleSets: [
        { name: "asn", behavior: "classical", type: "inline", payload: ["IP-ASN,13335,no-resolve", "DOMAIN,a.com"] },
        { name: "bad", behavior: "classical", type: "inline", payload: ["IP-ASN,0"] },
        { name: "dom", behavior: "domain", type: "inline", payload: ["IP-ASN,13335"] },
      ],
    });
    const v = validate(cfg, en);
    expect(v.by.get(cfg.ruleSets[0]!.id)).toBeUndefined();
    expect(v.by.get(cfg.ruleSets[1]!.id)?.[0]?.msg).toContain("Line 1");
    expect(v.by.get(cfg.ruleSets[2]!.id)?.map((i) => i.field)).toEqual(["payload"]);
  });

  it("translates every message into the active language", () => {
    const cfg = normalize({ nodes: [{ name: "", type: "anytls", server: "", port: 0 }] });
    expect(validate(cfg, zh).list.map((i) => i.msg)).toContain("请填写名称");
    expect(validate(cfg, en).list.map((i) => i.msg)).toContain("Enter a name");
  });
});

describe("refs", () => {
  const cfg = (): EditConfig => normalize(sample());

  it("counts references to a proxy and to a rule set", () => {
    const c = cfg();
    expect(proxyRefs(c, "hk")).toEqual({ groups: 1, nodes: 1, rules: 0, fallback: 0 });
    expect(refTotal(proxyRefs(c, "auto"))).toBe(1);
    expect(setRefs(c, "ads")).toEqual({ rules: 1 });
  });

  it("renames a proxy everywhere it is referenced and reports how many places changed", () => {
    const c = cfg();
    c.fallback = "auto";
    expect(renameProxy(c, "auto", "best")).toBe(2);
    expect(c.rules[1]?.target).toBe("best");
    expect(c.fallback).toBe("best");
    expect(renameProxy(c, "hk", "hongkong")).toBe(2);
    expect(c.groups[0]?.proxies).toEqual(["hongkong", "relay"]);
    expect(c.nodes[1]?.dialerProxy).toBe("hongkong");
    expect(renameSet(c, "ads", "blocklist")).toBe(1);
    expect(c.rules[0]?.value).toBe("blocklist");
  });

  it("clears dangling references when an item is removed", () => {
    const c = cfg();
    c.fallback = "auto";
    clearProxyRefs(c, "auto");
    expect(c.rules[1]?.target).toBe("");
    expect(c.fallback).toBe("DIRECT");
    clearProxyRefs(c, "hk");
    expect(c.groups[0]?.proxies).toEqual(["relay"]);
    expect(c.nodes[1]?.dialerProxy).toBe("");
    clearSetRefs(c, "ads");
    expect(c.rules[0]?.value).toBe("");
  });
});

describe("draft storage", () => {
  const memory = () => {
    const m = new Map<string, string>();
    return { m, storage: { getItem: (k: string) => m.get(k) ?? null, setItem: (k: string, v: string) => void m.set(k, v), removeItem: (k: string) => void m.delete(k) } };
  };

  it("uses the legacy key and structure", () => {
    const { m, storage } = memory();
    writeDraft(7, sample(), storage);
    const raw = JSON.parse(m.get(DRAFT_KEY) ?? "null") as { base: number; config: WireConfig; at: number };
    expect(raw.base).toBe(7);
    expect(raw.config).toEqual(sample());
    expect(typeof raw.at).toBe("number");
    expect(readDraft(storage)).toMatchObject({ base: 7, config: sample() });
    dropDraft(storage);
    expect(readDraft(storage)).toBeNull();
  });

  it("restores drafts written by the legacy editor and rejects malformed ones", () => {
    const { m, storage } = memory();
    m.set(DRAFT_KEY, JSON.stringify({ base: 3, config: { nodes: [] }, at: 1700000000000, stripped: true }));
    expect(readDraft(storage)).toMatchObject({ base: 3, at: 1700000000000, stripped: true });
    for (const bad of ["not json", "null", JSON.stringify({ base: "3", config: {} }), JSON.stringify({ base: 3 })]) {
      m.set(DRAFT_KEY, bad);
      expect(readDraft(storage)).toBeNull();
    }
    expect(readDraft(null)).toBeNull();
  });
});

describe("deployment progress", () => {
  const dev = (over: Record<string, unknown>) => ({ email: "a@x.test", deviceId: "d1", online: true, revision: 5, targetRevision: 5, applyStatus: "applied", state: "connected", lastSeenAt: 1_700_000_000, ...over });

  it("takes target revisions from the publish response and tolerates junk", () => {
    expect(buildTargets(["B@x.test", "a@x.test"], { targets: [{ email: "b@X.test", revision: 9.7 }, { email: "a@x.test", revision: -1 }, null, 4] })).toEqual([
      { email: "a@x.test", revision: null },
      { email: "B@x.test", revision: 9 },
    ]);
    expect(buildTargets(["a@x.test"], undefined)).toEqual([{ email: "a@x.test", revision: null }]);
  });

  it("cleans live devices and normalizes second timestamps", () => {
    expect(cleanDevices({})).toBeNull();
    const [d] = cleanDevices({ devices: [dev({ flows: [1, 2, 3] }), { nope: true }] }) ?? [];
    expect(d).toEqual({ email: "a@x.test", deviceId: "d1", online: true, lastSeenAt: 1_700_000_000_000, revision: 5, targetRevision: 5, state: "connected", applyStatus: "applied" });
  });

  it("derives a status for each device relative to the published revision", () => {
    const d = (over: Record<string, unknown>) => cleanDevices({ devices: [dev(over)] })![0]!;
    expect(deviceStatus(d({}), 5)).toBe("applied");
    expect(deviceStatus(d({ revision: 4 }), 5)).toBe("pending");
    expect(deviceStatus(d({ revision: null }), 5)).toBe("pending");
    expect(deviceStatus(d({ targetRevision: 6 }), 5)).toBe("superseded");
    expect(deviceStatus(d({ targetRevision: 4, applyStatus: "failed" }), 5)).toBe("failed");
    expect(deviceStatus(d({ targetRevision: 4, online: false, applyStatus: "pending" }), 5)).toBe("offline");
    expect(deviceStatus(d({ applyStatus: "mystery" }), 5)).toBe("unknown");
    expect(deviceStatus(d({ revision: 1 }), null)).toBe("applied");
  });

  it("summarizes progress and ignores superseded devices in the total", () => {
    const devices = cleanDevices({
      devices: [dev({}), dev({ deviceId: "d2", revision: 1 }), dev({ email: "b@x.test", targetRevision: 9 })],
    })!;
    const m = deployModel([{ email: "a@x.test", revision: 5 }, { email: "b@x.test", revision: 5 }, { email: "c@x.test", revision: null }], devices);
    expect(m.counts).toMatchObject({ applied: 1, pending: 1, superseded: 1 });
    expect(m.total).toBe(2);
    expect(m.none).toBe(1);
    expect(m.legacy).toBe(true);
  });

  it("backs off polling up to a cap", () => {
    expect([0, 1, 2, 3, 9].map(pollDelay)).toEqual([3000, 6000, 12000, 15000, 15000]);
  });
});
