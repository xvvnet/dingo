import {
  DEFAULT_PORT,
  NO_RESOLVE_TYPES,
  SS_DEFAULT_CIPHER,
  hasDialer,
  hasSkipCert,
  hasUdp,
  hasUsername,
  isTlsType,
  secretFamily,
} from "./constants";
import type {
  EditConfig,
  EditGroup,
  EditNode,
  EditRule,
  EditRuleSet,
  WireConfig,
  WireGroup,
  WireNode,
  WireRule,
  WireRuleSet,
} from "./types";

/* ───────────── 基础工具 ───────────── */

let idSeq = 0;
export const newId = (): string => `c${(idSeq += 1)}`;

export const str = (value: unknown): string =>
  typeof value === "string" ? value : value === null || value === undefined ? "" : String(value);
export const trim = (value: unknown): string => str(value).trim();
export const arr = (value: unknown): unknown[] => (Array.isArray(value) ? value : []);

export function toInt(value: unknown): number {
  if (typeof value === "number") return Number.isFinite(value) ? value : 0;
  const s = trim(value);
  if (!s) return 0;
  const n = Number(s);
  return Number.isFinite(n) ? n : 0;
}

const rec = (value: unknown): Record<string, unknown> =>
  value !== null && typeof value === "object" ? (value as Record<string, unknown>) : {};

export const emptyWire = (): WireConfig => ({ nodes: [], groups: [], ruleSets: [], rules: [], fallback: "DIRECT", ipv6: false });
export const emptyEdit = (): EditConfig => normalize(emptyWire());

/* ───────────── 服务端数据 → 编辑模型 ───────────── */

export function normalize(raw: unknown): EditConfig {
  const c = rec(raw);
  const nodes = arr(c.nodes).map((item): EditNode => {
    const n = rec(item);
    const out: EditNode = {
      id: newId(),
      name: str(n.name),
      type: str(n.type) || "anytls",
      server: str(n.server),
      port: toInt(n.port),
    };
    if (n.cipher !== undefined && n.cipher !== null) out.cipher = str(n.cipher);
    if (n.password !== undefined && n.password !== null) out.password = str(n.password);
    if (n.username !== undefined && n.username !== null) out.username = str(n.username);
    if (n.sni !== undefined && n.sni !== null) out.sni = str(n.sni);
    if (n.dialerProxy !== undefined && n.dialerProxy !== null) out.dialerProxy = str(n.dialerProxy);
    if (typeof n.udp === "boolean") out.udp = n.udp;
    if (typeof n.skipCertVerify === "boolean") out.skipCertVerify = n.skipCertVerify;
    return out;
  });
  const groups = arr(c.groups).map((item): EditGroup => {
    const g = rec(item);
    return {
      id: newId(),
      name: str(g.name),
      type: str(g.type) || "fallback",
      proxies: arr(g.proxies).map(str),
      url: str(g.url),
      interval: toInt(g.interval),
    };
  });
  const ruleSets = arr(c.ruleSets).map((item): EditRuleSet => {
    const s = rec(item);
    const out: EditRuleSet = { id: newId(), name: str(s.name), behavior: str(s.behavior) || "domain", type: str(s.type) || "inline" };
    if (out.type === "http") {
      out.url = str(s.url);
      out.interval = toInt(s.interval);
      out.format = str(s.format) || "yaml";
    } else {
      out.payload = arr(s.payload).map(str);
    }
    return out;
  });
  const rules = arr(c.rules).map((item): EditRule => {
    const r = rec(item);
    const out: EditRule = { id: newId(), type: str(r.type) || "DOMAIN-SUFFIX", value: str(r.value), target: str(r.target) };
    if (r.noResolve === true) out.noResolve = true;
    return out;
  });
  return { nodes, groups, ruleSets, rules, fallback: str(c.fallback) || "DIRECT", ipv6: c.ipv6 === true };
}

/* ───────────── 编辑模型 → 发送/比较用的干净对象(固定键序,去掉无关/空的可选键) ───────────── */

type NodeLike = WireNode & { id?: string };
type SetLike = WireRuleSet & { id?: string };
type RuleLike = WireRule & { id?: string };
type GroupLike = WireGroup & { id?: string };
export interface ConfigLike {
  nodes: readonly NodeLike[];
  groups: readonly GroupLike[];
  ruleSets: readonly SetLike[];
  rules: readonly RuleLike[];
  fallback: string;
  ipv6: boolean;
}

export function serialize(c: ConfigLike): WireConfig {
  const nodes = c.nodes.map((n): WireNode => {
    const o: WireNode = { name: trim(n.name), type: n.type, server: trim(n.server), port: toInt(n.port) };
    if (n.type === "ss" && trim(n.cipher)) o.cipher = trim(n.cipher);
    if (hasUsername(n.type) && trim(n.username)) o.username = trim(n.username);
    if (str(n.password)) o.password = n.password;
    if (isTlsType(n.type) && trim(n.sni)) o.sni = trim(n.sni);
    if (hasUdp(n.type) && typeof n.udp === "boolean") o.udp = n.udp;
    if (hasDialer(n.type) && trim(n.dialerProxy)) o.dialerProxy = trim(n.dialerProxy);
    if (hasSkipCert(n.type) && typeof n.skipCertVerify === "boolean") o.skipCertVerify = n.skipCertVerify;
    return o;
  });
  const groups = c.groups.map(
    (g): WireGroup => ({ name: trim(g.name), type: g.type, proxies: g.proxies.map(trim), url: trim(g.url), interval: toInt(g.interval) }),
  );
  const ruleSets = c.ruleSets.map((s): WireRuleSet => {
    const o: WireRuleSet = { name: trim(s.name), behavior: s.behavior, type: s.type };
    if (s.type === "http") {
      o.url = trim(s.url);
      o.interval = toInt(s.interval);
      o.format = s.format || "yaml";
    } else {
      o.payload = (s.payload ?? []).map(trim).filter(Boolean);
    }
    return o;
  });
  const rules = c.rules.map((r): WireRule => {
    const o: WireRule = { type: r.type, value: trim(r.value), target: trim(r.target) };
    if (r.noResolve === true && NO_RESOLVE_TYPES.has(r.type)) o.noResolve = true;
    return o;
  });
  return { nodes, groups, ruleSets, rules, fallback: trim(c.fallback) || "DIRECT", ipv6: !!c.ipv6 };
}

export const wireJSON = (c: ConfigLike): string => JSON.stringify(serialize(c));

/* 从已存版本得到一份全新的编辑副本(全新 id,不与任何旧对象共享) */
export const editCopy = (wire: WireConfig): EditConfig => normalize(wire);

/* ───────────── 默认值 / 命名 ───────────── */

export function uniqueName(base: string, taken: ReadonlySet<string>): string {
  for (let i = 1; i < 10_000; i += 1) {
    const n = `${base} ${i}`;
    if (!taken.has(n)) return n;
  }
  return `${base} ${Date.now()}`;
}

export function copyName(name: string, suffix: string, taken: ReadonlySet<string>): string {
  const n = name + suffix;
  if (!taken.has(n)) return n;
  for (let i = 2; i < 10_000; i += 1) {
    const c = `${n} ${i}`;
    if (!taken.has(c)) return c;
  }
  return `${n} ${Date.now()}`;
}

export const takenProxyNames = (c: Pick<EditConfig, "nodes" | "groups">): Set<string> =>
  new Set([...c.nodes, ...c.groups].map((x) => trim(x.name)));
export const takenSetNames = (c: Pick<EditConfig, "ruleSets">): Set<string> => new Set(c.ruleSets.map((x) => trim(x.name)));

/* 把节点切换成另一种协议:丢弃新协议不认的字段,补上新协议需要的默认值,避免跨协议残留。
 * 直接修改传入对象(可用于 store 的 produce 草稿)。端口仍是旧协议默认值时跟着换成新协议默认值。 */
export function retypeNode(x: WireNode, type: string): void {
  const old = x.type;
  if (old === type) return;
  if (secretFamily(old) !== secretFamily(type)) delete x.password;
  const next = DEFAULT_PORT[type];
  if (next !== undefined && x.port === DEFAULT_PORT[old]) x.port = next;
  x.type = type;
  if (type === "ss") x.cipher = SS_DEFAULT_CIPHER;
  else delete x.cipher;
  if (!hasUsername(type)) delete x.username;
  if (!isTlsType(type)) delete x.sni;
  if (!hasDialer(type)) delete x.dialerProxy;
  if (!hasSkipCert(type)) delete x.skipCertVerify;
  if (!hasUdp(type)) delete x.udp;
  else if (x.udp === undefined) x.udp = type !== "socks5";
  if ((isTlsType(type) || type === "ss") && x.password === undefined) x.password = "";
}

export function newNode(type: string, name: string): EditNode {
  const n: EditNode = { id: newId(), name, type, server: "", port: DEFAULT_PORT[type] ?? 1080 };
  if (isTlsType(type) || type === "ss") n.password = "";
  if (type === "ss") n.cipher = SS_DEFAULT_CIPHER;
  if (hasUdp(type)) n.udp = type !== "socks5";
  return n;
}

export const newGroup = (name: string, probe: string): EditGroup => ({
  id: newId(),
  name,
  type: "fallback",
  proxies: [],
  url: probe,
  interval: 300,
});

export const newRuleSet = (name: string): EditRuleSet => ({ id: newId(), name, behavior: "domain", type: "inline", payload: [] });

export function newRule(c: Pick<EditConfig, "nodes" | "groups">): EditRule {
  const first = c.groups[0] ?? c.nodes[0];
  return { id: newId(), type: "DOMAIN-SUFFIX", value: "", target: first ? trim(first.name) : "DIRECT" };
}
