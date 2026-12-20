// The flow view's data model: pure functions over the rows, so they run (and are tested) anywhere. Its text
// comes from `locales/flow.yml` through `tr` (`nsh/i18n`'s `t`); the functions that write text take an optional last
// `locale`, and follow the language shown when it is left out.
//
// What the engine labels itself it labels in Chinese (engine/diagnostics.rs: 直连, 拦截, 默认, 域名后缀 ...).
// Those labels stay the data, the keys of filters, drills, colours and ordering, in every language: only what the
// page shows goes through `displayLabel`. Names of the user's own (a policy group, a node, a domain) show as they are.
//
// rows → normalize → scope (range / search / drill path) → aggregate → layout (bounded, ordered, no
// avoidable crossings). Every step keeps the total, in bytes or in connections: what goes in comes out, long
// tails included.

import type { TranslationKey } from "nsh/i18n";
import { formatBytes, tr, trCount } from "../format";
import { flowDetail, type FlowNetwork, type FlowRow, type FlowStatus } from "../telemetry";

/** The table never shows more than this many rows; the search and the graph still cover all of them. */
export const TABLE_LIMIT = 80;

export type Dim = "policy" | "rule" | "domain" | "outbound";
/** The dimensions the left column can show; the right column is always the outbound. */
export type LeftDim = "policy" | "rule" | "domain";

/** The name of a dimension in the language shown: read where it is shown, so it follows a change of language. */
export const DIM_LABEL: Record<Dim, string> = {
  get policy() {
    return tr("flow.dim.policy");
  },
  get rule() {
    return tr("flow.dim.rule");
  },
  get domain() {
    return tr("flow.dim.domain");
  },
  get outbound() {
    return tr("flow.dim.outbound");
  },
};

/** The name of a dimension in `locale` (the language shown when left out). */
export function dimLabel(dim: Dim, locale?: string): string {
  return tr(`flow.dim.${dim}`, undefined, locale);
}
const LEFT_ORDER: readonly LeftDim[] = ["policy", "rule", "domain"];

/** The label of the aggregated tail in either column. */
export const OTHER = "\u0000other";
/** The tail's name in Chinese, as the data (`Step.label`) keeps it; the page shows `tailLabel`. */
export const OTHER_LABEL = "其他";

/** What the tail reads on the page: `其他 12 项`, `Other (12)`. */
export function tailLabel(count: number, locale?: string): string {
  return tr("flow.tail", { n: count }, locale);
}

// ── the engine's own labels ────────────────────────────────────────────────────────────────────

const RULE_LABELS = new Map<string, TranslationKey>([
  ["默认", "flow.label.default"],
  ["直连", "flow.label.direct"],
  ["拦截", "flow.label.reject"],
  ["全局", "flow.label.global"],
  ["完整域名", "flow.label.domain"],
  ["域名后缀", "flow.label.domainSuffix"],
  ["域名关键词", "flow.label.domainKeyword"],
  ["域名通配", "flow.label.domainWildcard"],
  ["域名正则", "flow.label.domainRegex"],
  ["站点分组", "flow.label.geosite"],
  ["国家地区", "flow.label.geoip"],
  ["IPv4 规则", "flow.label.ipv4"],
  ["IPv6 规则", "flow.label.ipv6"],
  ["IP 后缀", "flow.label.ipSuffix"],
  ["ASN 规则", "flow.label.asn"],
  ["端口规则", "flow.label.port"],
  ["协议规则", "flow.label.network"],
  ["应用规则", "flow.label.app"],
  ["组合规则", "flow.label.combined"],
  ["入站规则", "flow.label.inbound"],
  ["规则组", "flow.label.ruleSet"],
  ["其他规则", "flow.label.otherRule"],
  ["未知规则", "flow.label.unknownRule"],
]);
const EXIT_LABELS = new Map<string, TranslationKey>([
  ["直连", "flow.label.direct"],
  ["拦截", "flow.label.reject"],
  ["未知出口", "flow.label.unknownExit"],
]);
const DOMAIN_LABELS = new Map<string, TranslationKey>([["未知域名", "flow.label.unknownDomain"]]);
/** A policy is the rule's own label, or the outer group's (the engine labels 直连 and 拦截 there too). */
const LABELS: Record<Dim, Map<string, TranslationKey>> = { policy: RULE_LABELS, rule: RULE_LABELS, domain: DOMAIN_LABELS, outbound: EXIT_LABELS };

/**
 * A value of `dim` as the page shows it: the engine's built-in labels in the language shown (or `locale`), anything
 * else (a custom group, a node, a domain, a rule set's name) as it is. The value itself stays the key.
 */
export function displayLabel(dim: Dim, value: string, locale?: string): string {
  const key = LABELS[dim].get(value);
  return key ? tr(key, undefined, locale) : value;
}

// ── rows ─────────────────────────────────────────────────────────────────────────────────────────

export interface Item {
  id: string;
  startedAt: number;
  /** 0 while the connection is still open. */
  endedAt: number;
  active: boolean;
  domain: string;
  rule: string;
  policy: string;
  outbound: string;
  up: number;
  down: number;
  bytes: number;
  /** How many connections the row stands for (grouped rows carry more than one). */
  count: number;
  /** From native 1.3, null when it did not say: never inferred from the other fields. */
  network: FlowNetwork | null;
  status: FlowStatus | null;
  /** Milliseconds, null when native has no measurement. */
  latencyMs: number | null;
}

const num = (v: unknown): number => (typeof v === "number" && Number.isFinite(v) && v > 0 ? Math.floor(v) : 0);
const text = (v: unknown, fallback: string): string => {
  const s = typeof v === "string" ? v.replace(/[\u0000-\u001f\u007f]+/g, " ").trim() : "";
  return s === "" ? fallback : s.length > 160 ? `${s.slice(0, 159)}…` : s;
};

/**
 * Cleans rows from native: strings trimmed and defaulted (a missing policy reads as its rule), numbers made
 * finite and non-negative, and rows with the same id collapsed to the last one (ids are stable per connection,
 * so a repeat is a newer reading, never a second connection).
 */
export function normalize(rows: readonly FlowRow[] | null | undefined): Item[] {
  const byId = new Map<string, Item>();
  let anon = 0;
  for (const r of rows ?? []) {
    if (!r || typeof r !== "object") continue;
    const rule = text(r.rule, "未知规则");
    const detail = flowDetail(r as unknown as Record<string, unknown>);
    const up = num(r.uploaded);
    const down = num(r.downloaded);
    const endedAt = num(r.endedAt);
    const id = typeof r.id === "string" && r.id !== "" ? r.id : `~${anon++}`;
    byId.set(id, {
      id,
      startedAt: num(r.startedAt),
      endedAt,
      active: endedAt === 0,
      domain: text(r.domain, "未知域名"),
      rule,
      policy: text(r.policy, rule),
      outbound: text(r.outbound, "未知出口"),
      up,
      down,
      bytes: up + down,
      count: Math.max(1, num(r.count)),
      network: detail.network ?? null,
      status: detail.status ?? null,
      latencyMs: detail.latencyMs ?? null,
    });
  }
  return [...byId.values()];
}

// ── ranges and search ────────────────────────────────────────────────────────────────────────────

export interface RangeDef {
  id: "5m" | "15m" | "session";
  /** In the language shown, read where it is shown. */
  readonly label: string;
  ms: number;
}
/** The local session's rolling history only: the client never holds more than that, so nothing longer is offered. */
export const RANGES: readonly RangeDef[] = [
  {
    id: "5m",
    get label() {
      return tr("flow.range.5m");
    },
    ms: 5 * 60_000,
  },
  {
    id: "15m",
    get label() {
      return tr("flow.range.15m");
    },
    ms: 15 * 60_000,
  },
  {
    id: "session",
    get label() {
      return tr("flow.range.session");
    },
    ms: Infinity,
  },
];

/** A range's name in `locale` (the language shown when left out). */
export function rangeLabel(id: RangeDef["id"], locale?: string): string {
  return tr(`flow.range.${id}`, undefined, locale);
}
export const DEFAULT_RANGE: RangeDef["id"] = "15m";

/** What the graph weighs: the bytes a connection moved, or the connections themselves (so idle ones show too). */
export type Metric = "bytes" | "count";

/** Whether a connection was open at any point in the last `ms` (an open one always was). */
export function inRange(item: Item, now: number, ms: number): boolean {
  return ms === Infinity || item.active || item.endedAt >= now - ms;
}

/** The network as the page shows it (`TCP`, `UDP`), or "" when native did not say. */
export function networkLabel(network: FlowNetwork | null, locale?: string): string {
  return network === null ? "" : tr(`flow.net.${network}`, undefined, locale);
}

/** The status as the page shows it (`已关闭`, `Timed out`), or "" when native did not say. */
export function statusLabel(status: FlowStatus | null, locale?: string): string {
  return status === null ? "" : tr(`flow.status.${status}`, undefined, locale);
}

/** A measured latency, short: `42 ms`, `<1 ms`, `1.3 s`. "" when there is none: a missing measurement is not zero. */
export function formatLatency(ms: number | null, locale?: string): string {
  if (ms === null || !Number.isFinite(ms) || ms < 0) return "";
  if (ms < 1) return tr("flow.latency.lt1", undefined, locale);
  if (ms < 1000) return tr("flow.latency.ms", { ms: Math.round(ms) }, locale);
  return tr("flow.latency.s", { s: (ms / 1000).toFixed(ms < 10_000 ? 1 : 0) }, locale);
}

/**
 * The details a row adds to its domain, in the language shown: network, status, latency, only the ones native
 * gave. An open connection's status `active` is left out: its elapsed time already says so.
 */
export function detailParts(item: Item, locale?: string): string[] {
  const parts: string[] = [];
  if (item.network !== null) parts.push(networkLabel(item.network, locale));
  if (item.status !== null && !(item.status === "active" && item.active)) parts.push(statusLabel(item.status, locale));
  const latency = formatLatency(item.latencyMs, locale);
  if (latency !== "") parts.push(latency);
  return parts;
}

/**
 * Every whitespace-separated term must appear in the domain, rule, policy, outbound, network or status
 * (case-insensitive): in the value the engine gave, or in the name the page shows for it (`直连` is found by
 * `direct` in English, `timeout` by `超时`). A shown latency (`42 ms`) is found too.
 */
export function matches(item: Item, query: string, locale?: string): boolean {
  const terms = query.toLowerCase().split(/\s+/).filter(Boolean);
  if (terms.length === 0) return true;
  const raw = [item.domain, item.rule, item.policy, item.outbound];
  const shown = [displayLabel("domain", item.domain, locale), displayLabel("rule", item.rule, locale), displayLabel("policy", item.policy, locale), displayLabel("outbound", item.outbound, locale)];
  const extra = [item.network ?? "", item.status ?? "", networkLabel(item.network, locale), statusLabel(item.status, locale), formatLatency(item.latencyMs, locale)];
  const hay = [...raw, ...shown.filter((v, i) => v !== raw[i]), ...extra.filter(Boolean)].join("\n").toLowerCase();
  return terms.every((t) => hay.includes(t));
}

// ── drill path ───────────────────────────────────────────────────────────────────────────────────

/** One drill: keep only rows whose `dim` is one of `values` (several when it stands for an aggregated tail). */
export interface Step {
  dim: Dim;
  values: string[];
  /** The raw name (the engine's own, in Chinese, for a built-in label); the page shows `stepText`. */
  label: string;
  /** For an opened tail: how many values it folds. */
  tail?: number;
}

/** What a step reads on the page, in the language shown (or `locale`): the tail by its count, a value by its display name. */
export function stepText(step: Step, locale?: string): string {
  if (step.tail !== undefined) return tailLabel(step.tail, locale);
  return step.values.length === 1 ? displayLabel(step.dim, step.values[0]!, locale) : step.label;
}

export function applyPath(items: readonly Item[], path: readonly Step[]): Item[] {
  let out = items as Item[];
  for (const step of path) {
    const keep = new Set(step.values);
    out = out.filter((it) => keep.has(it[step.dim]));
  }
  return out;
}

/** The rows a view starts from: the time range first, then the search inside it. */
export function pool(items: readonly Item[], now: number, rangeMs: number, query: string, locale?: string): Item[] {
  const inside = items.filter((it) => inRange(it, now, rangeMs));
  return query.trim() ? inside.filter((it) => matches(it, query, locale)) : inside;
}

export type By = "auto" | LeftDim;

/**
 * The dimension the left column shows. `auto` starts at the policy, or at the rule once the policies collapse
 * (one distinct policy, nothing to tell apart); a chosen dimension starts there. Then it walks policy → rule →
 * domain past every dimension already settled to one value, and rests on the last when all three are.
 */
export function leftDim(by: By, rows: readonly Item[], path: readonly Step[]): LeftDim {
  let start: LeftDim = by === "auto" ? "rule" : by;
  if (by === "auto") {
    const seen = new Set<string>();
    for (const r of rows) {
      seen.add(r.policy);
      if (seen.size > 1) {
        start = "policy";
        break;
      }
    }
  }
  // A step on several values (an opened tail) still has its dimension to show; only a single value settles it.
  const drilled = new Set(path.filter((s) => s.values.length === 1).map((s) => s.dim));
  const from = LEFT_ORDER.indexOf(start);
  for (let i = 0; i < LEFT_ORDER.length; i++) {
    const d = LEFT_ORDER[(from + i) % LEFT_ORDER.length]!;
    if (!drilled.has(d)) return d;
  }
  return LEFT_ORDER[(from + LEFT_ORDER.length - 1) % LEFT_ORDER.length]!;
}

// ── aggregation ──────────────────────────────────────────────────────────────────────────────────

export interface Agg {
  left: LeftDim;
  metric: Metric;
  /** The weight in the scoped rows, in `metric`; every column and every link set sums to this. */
  total: number;
  /** Bytes in the scoped rows, whatever the metric. */
  bytes: number;
  /** Connections the rows stand for. */
  connections: number;
  leftTotals: Map<string, number>;
  rightTotals: Map<string, number>;
  leftCounts: Map<string, number>;
  rightCounts: Map<string, number>;
  leftBytes: Map<string, number>;
  rightBytes: Map<string, number>;
  /** left → right → weight */
  cells: Map<string, Map<string, number>>;
}

const add = (m: Map<string, number>, k: string, v: number) => m.set(k, (m.get(k) ?? 0) + v);

/**
 * Sums the rows by the left dimension and the outbound. In bytes a row weighs what it moved, so idle ones carry
 * nothing; in count it weighs the connections it stands for, so every row shows.
 */
export function aggregate(rows: readonly Item[], left: LeftDim, metric: Metric = "bytes"): Agg {
  const agg: Agg = {
    left,
    metric,
    total: 0,
    bytes: 0,
    connections: 0,
    leftTotals: new Map(),
    rightTotals: new Map(),
    leftCounts: new Map(),
    rightCounts: new Map(),
    leftBytes: new Map(),
    rightBytes: new Map(),
    cells: new Map(),
  };
  for (const r of rows) {
    agg.connections += r.count;
    agg.bytes += r.bytes;
    const w = metric === "bytes" ? r.bytes : r.count;
    if (w <= 0) continue;
    const l = r[left];
    const o = r.outbound;
    agg.total += w;
    add(agg.leftTotals, l, w);
    add(agg.rightTotals, o, w);
    add(agg.leftCounts, l, r.count);
    add(agg.rightCounts, o, r.count);
    add(agg.leftBytes, l, r.bytes);
    add(agg.rightBytes, o, r.bytes);
    let row = agg.cells.get(l);
    if (!row) agg.cells.set(l, (row = new Map()));
    add(row, o, w);
  }
  return agg;
}

/** What a node or link weighs, as the page says it. */
export function formatWeight(metric: Metric, value: number, locale?: string): string {
  return metric === "bytes" ? formatBytes(value) : connections(value, locale);
}

/** A number of connections, short: `3 条`, `3 conn.`. */
export function connections(n: number, locale?: string): string {
  return tr("flow.conn.short", { n: Math.round(n) }, locale);
}

/** A number of connections, in full for a tooltip: `3 条连接`, `1 connection`, `3 connections`. */
export function connectionsLong(n: number, locale?: string): string {
  return trCount("flow.conn.long", n, {}, locale);
}

// ── layout ───────────────────────────────────────────────────────────────────────────────────────

export interface LNode {
  key: string;
  side: 0 | 1;
  /** What the column holds: the layout's left dimension, or the outbound. */
  dim: Dim;
  /** The value it stands for (`OTHER` for the tail). */
  id: string;
  label: string;
  /** Its weight, in the layout's metric. */
  value: number;
  /** Connections in it. */
  count: number;
  /** Bytes in it, whatever the metric. */
  bytes: number;
  /** For the tail: the values folded into it, strongest first. */
  members: string[] | null;
  color: string;
  x: number;
  y: number;
  h: number;
}

export interface LLink {
  s: LNode;
  t: LNode;
  value: number;
  /** Top edge at the source / target bar. */
  sy: number;
  ty: number;
  /** Thickness on the page. */
  h: number;
}

export interface Order {
  left: string[];
  right: string[];
}

export interface Layout {
  width: number;
  height: number;
  leftDim: LeftDim;
  metric: Metric;
  left: LNode[];
  right: LNode[];
  links: LLink[];
  total: number;
  /** Bytes in the whole graph, whatever the metric. */
  bytes: number;
  /** Bar geometry shared by every node. */
  barW: number;
  xl: number;
  xr: number;
  labelL: number;
  labelR: number;
  top: number;
  order: Order;
}

export const MIN_NODE = 12;
export const NODE_GAP = 6;
export const TOP = 24;
export const BAR_W = 8;
/** The most ribbons a graph draws: past it the weakest nodes fold into the tails until it fits. */
export const LINK_BUDGET = 35;
/** The height of the whole graph when it is one band from one node to one node, and what each further band adds. */
export const SOLE_HEIGHT = 50;
export const BAND_HEIGHT = 34;

/** The most the graph may stand high with `bands` nodes in its fuller column, so a few thin paths never become slabs. */
export function bandCap(bands: number): number {
  return SOLE_HEIGHT + Math.max(0, bands - 1) * BAND_HEIGHT;
}

const WARM = ["#ED5B34", "#F28A3A", "#E5A23C", "#D9482B", "#F4A261", "#C9552F", "#F0B868", "#E26D4C"];
const COOL = ["#2F6DA8", "#4C8BC9", "#3E7FA6", "#5B9BD5", "#34607F", "#6AA3C6", "#4A74A8", "#7FAFD6"];
const NEUTRAL = "#9AA3AE";
const DIRECT = "#5B6776";

/** The direct outbound, in either of its names: it always keeps a node of its own. */
export function isDirect(id: string): boolean {
  return id === "直连" || id.toUpperCase() === "DIRECT";
}

function hash(s: string): number {
  let h = 2166136261;
  for (let i = 0; i < s.length; i++) h = Math.imul(h ^ s.charCodeAt(i), 16777619);
  return h >>> 0;
}

/** A node's colour from its name alone, so it never changes as the numbers move. Left is warm, right is cold. */
export function colorFor(id: string, side: 0 | 1): string {
  if (id === OTHER) return NEUTRAL;
  if (side === 1 && isDirect(id)) return DIRECT;
  const p = side === 0 ? WARM : COOL;
  return p[hash(id) % p.length]!;
}

const byValueDesc = (totals: Map<string, number>) => (a: string, b: string) =>
  (totals.get(b)! - totals.get(a)!) || (a < b ? -1 : a > b ? 1 : 0);

/**
 * The strongest `k` values in order, the rest as a tail — unless the tail would be a single value, which stays.
 * A `pinned` value never folds: it stays beside them, as the direct outbound does.
 */
export function topK(totals: Map<string, number>, k: number, pinned?: (id: string) => boolean): { kept: string[]; tail: string[] } {
  const all = [...totals.keys()].sort(byValueDesc(totals));
  if (all.length <= k + 1) return { kept: all, tail: [] };
  const kept = all.slice(0, k);
  const tail: string[] = [];
  for (const id of all.slice(k)) (pinned?.(id) ? kept : tail).push(id);
  if (tail.length === 1) kept.push(tail.pop()!);
  return { kept, tail };
}

/** How many nodes a column of this height can hold, one of which may be the tail. */
export function capacity(height: number): number {
  const avail = Math.max(0, height - TOP - 6);
  return Math.max(2, Math.floor((avail + NODE_GAP) / (MIN_NODE + NODE_GAP)));
}

/**
 * Sorts by value, strongest first, the tail last — but where two neighbours are within `near` of each other and
 * the previous order had them the other way round, the previous order stays, so refreshes do not shuffle.
 */
function stableByValue(keys: string[], totals: Map<string, number>, prev: readonly string[] | undefined, near = 0.1): string[] {
  const body = keys.filter((k) => k !== OTHER).sort(byValueDesc(totals));
  if (prev && prev.length > 1) {
    const rank = new Map(prev.map((k, i) => [k, i]));
    let moved = true;
    for (let guard = 0; moved && guard < 200; guard++) {
      moved = false;
      for (let i = 0; i + 1 < body.length; i++) {
        const a = body[i]!;
        const b = body[i + 1]!;
        const ra = rank.get(a);
        const rb = rank.get(b);
        if (ra === undefined || rb === undefined || ra < rb) continue;
        const va = totals.get(a)!;
        const vb = totals.get(b)!;
        if (va - vb <= near * Math.max(va, vb)) {
          body[i] = b;
          body[i + 1] = a;
          moved = true;
        }
      }
    }
  }
  return keys.includes(OTHER) ? [...body, OTHER] : body;
}

/** Pairs of links that cross: one starts above the other and ends below it. */
export function countCrossings(cells: readonly { l: number; r: number }[]): number {
  let n = 0;
  for (let i = 0; i < cells.length; i++) {
    for (let j = i + 1; j < cells.length; j++) {
      const a = cells[i]!;
      const b = cells[j]!;
      if ((a.l < b.l && a.r > b.r) || (a.l > b.l && a.r < b.r)) n++;
    }
  }
  return n;
}

function crossingsFor(links: readonly { l: string; r: string }[], left: readonly string[], right: readonly string[]): number {
  const li = new Map(left.map((k, i) => [k, i]));
  const ri = new Map(right.map((k, i) => [k, i]));
  return countCrossings(links.map((c) => ({ l: li.get(c.l)!, r: ri.get(c.r)! })));
}

/**
 * Orders the right column to cross as little as it can given the left: by the weighted mean position of what
 * feeds each node, then adjacent swaps while one lowers the crossings. The tail stays last. When the previous
 * order is just as good, it is kept.
 */
function orderRight(
  links: readonly { l: string; r: string; v: number }[],
  left: readonly string[],
  rightTotals: Map<string, number>,
  prev: readonly string[] | undefined,
): string[] {
  const li = new Map(left.map((k, i) => [k, i]));
  const keys = [...rightTotals.keys()];
  const body = keys.filter((k) => k !== OTHER);
  const tail = keys.includes(OTHER) ? [OTHER] : [];
  const sum = new Map<string, number>();
  const wsum = new Map<string, number>();
  for (const c of links) {
    sum.set(c.r, (sum.get(c.r) ?? 0) + c.v * li.get(c.l)!);
    wsum.set(c.r, (wsum.get(c.r) ?? 0) + c.v);
  }
  const bary = (k: string) => (wsum.get(k) ? sum.get(k)! / wsum.get(k)! : 0);
  const cmp = byValueDesc(rightTotals);
  body.sort((a, b) => bary(a) - bary(b) || cmp(a, b));
  const cost = (order: string[]) => crossingsFor(links, left, [...order, ...tail]);
  let best = cost(body);
  for (let pass = 0; pass < 24; pass++) {
    let improved = false;
    for (let i = 0; i + 1 < body.length; i++) {
      [body[i], body[i + 1]] = [body[i + 1]!, body[i]!];
      const c = cost(body);
      if (c < best) {
        best = c;
        improved = true;
      } else [body[i], body[i + 1]] = [body[i + 1]!, body[i]!];
    }
    if (!improved) break;
  }
  if (prev && prev.length > 0) {
    const rank = new Map(prev.map((k, i) => [k, i]));
    const known = body.filter((k) => rank.has(k)).sort((a, b) => rank.get(a)! - rank.get(b)!);
    const fresh = body.filter((k) => !rank.has(k));
    const sticky = [...known, ...fresh];
    if (cost(sticky) <= best) return [...sticky, ...tail];
  }
  return [...body, ...tail];
}

/** The scale (page pixels per byte) at which a column of these values, each at least `MIN_NODE` high, just fills `avail`. */
function fitScale(values: readonly number[], avail: number): number {
  const room = avail - NODE_GAP * Math.max(0, values.length - 1);
  const used = (s: number) => values.reduce((t, v) => t + Math.max(MIN_NODE, v * s), 0);
  const sum = values.reduce((a, b) => a + b, 0);
  if (sum <= 0 || room <= 0) return 0;
  let lo = 0;
  let hi = room / sum;
  if (used(hi) <= room) return hi;
  for (let i = 0; i < 40; i++) {
    const mid = (lo + hi) / 2;
    if (used(mid) > room) hi = mid;
    else lo = mid;
  }
  return lo;
}

export interface LayoutOptions {
  prev?: Order | null;
  /** Caps on kept nodes per column; by default what the height holds (left up to 10, right up to 7). */
  maxLeft?: number;
  maxRight?: number;
  /** The most ribbons to draw (`LINK_BUDGET`). */
  maxLinks?: number;
  /** Room for the labels on each side, from `labelSpace`; by default a share of the width. */
  labelL?: number;
  labelR?: number;
}

/** The label columns of a graph `width` wide: a share of it, grown to what the labels measure, never at the ribbons' cost. */
export function labelSpace(width: number, needL = 0, needR = 0): { labelL: number; labelR: number } {
  const baseL = Math.round(Math.min(190, Math.max(96, width * 0.21)));
  const baseR = Math.round(Math.min(150, Math.max(84, width * 0.18)));
  const extraL = Math.max(0, Math.ceil(needL) - baseL);
  const extraR = Math.max(0, Math.ceil(needR) - baseR);
  // The ribbons keep at least 220 points between the bars.
  const spare = Math.max(0, width - 2 * BAR_W - 220 - baseL - baseR);
  const k = extraL + extraR > spare ? spare / (extraL + extraR) : 1;
  return { labelL: baseL + Math.floor(extraL * k), labelR: baseR + Math.floor(extraR * k) };
}

interface Kept {
  kept: string[];
  tail: string[];
}

const nodesOf = (k: Kept) => k.kept.length + (k.tail.length > 0 ? 1 : 0);

/** The weight a column keeps visible: everything but its tail. */
function shown(totals: Map<string, number>, k: Kept): number {
  let t = 0;
  for (const id of k.kept) t += totals.get(id)!;
  return t;
}

/**
 * The kept nodes of both columns: of every pair of sizes within the caps whose ribbons fit the budget, the one
 * that leaves the least weight in the tails, then the fewest ribbons (the least tangle). Always found: two kept
 * nodes a side is at most nine ribbons, plus the direct outbound's.
 */
function chooseKept(agg: Agg, kl0: number, kr0: number, budget: number): { L: Kept; R: Kept } {
  const cols = (totals: Map<string, number>, k0: number) => {
    const seen = new Set<string>();
    const out: Kept[] = [];
    for (let k = k0; k >= 2; k--) {
      const c = topK(totals, k, isDirect);
      const key = c.kept.join("\u0001");
      if (!seen.has(key)) {
        seen.add(key);
        out.push(c);
      }
    }
    return out;
  };
  const ls = cols(agg.leftTotals, kl0);
  const rs = cols(agg.rightTotals, kr0);
  let best: { L: Kept; R: Kept; seen: number; links: number } | null = null;
  for (const L of ls) {
    const sl = shown(agg.leftTotals, L);
    for (const R of rs) {
      const links = linksWith(agg, L, R);
      if (links > budget) continue;
      const seen = sl + shown(agg.rightTotals, R);
      if (!best || seen > best.seen || (seen === best.seen && links < best.links)) best = { L, R, seen, links };
    }
  }
  if (best) return best;
  // Nothing fits (not reachable with the direct outbound alone pinned): the smallest columns there are.
  return { L: ls[ls.length - 1]!, R: rs[rs.length - 1]! };
}

/** The ribbons the graph would draw with these columns, tails folded. */
function linksWith(agg: Agg, L: Kept, R: Kept): number {
  const lk = new Set(L.kept);
  const rk = new Set(R.kept);
  const seen = new Set<string>();
  for (const [l, row] of agg.cells) {
    const a = lk.has(l) ? l : OTHER;
    for (const r of row.keys()) seen.add(`${a}\u0001${rk.has(r) ? r : OTHER}`);
  }
  return seen.size;
}

/**
 * Lays the aggregate out in `width` × `height` points: the strongest nodes of each column, the rest as one
 * clickable tail each. Nodes drop into the tails until at most `LINK_BUDGET` ribbons remain, the fewest and weakest
 * that do it (the direct outbound never does), so a dense history stays readable and its tails open to the next
 * strongest. Totals are conserved:
 * each column, and the links, sum to `agg.total`. A graph of a few bands stays a few bands high, centred.
 */
export function layout(agg: Agg, width: number, height: number, opts: LayoutOptions = {}): Layout {
  const cap = capacity(height);
  const budget = opts.maxLinks ?? LINK_BUDGET;
  const kl0 = Math.max(2, Math.min(opts.maxLeft ?? 10, cap - 1));
  const kr0 = Math.max(2, Math.min(opts.maxRight ?? 7, cap - 1));
  const { L, R } = chooseKept(agg, kl0, kr0, budget);
  const lk = new Set(L.kept);
  const rk = new Set(R.kept);

  // Fold the tails, link by link, so nothing is lost.
  const folded = new Map<string, Map<string, number>>();
  const lt = new Map<string, number>();
  const rt = new Map<string, number>();
  const lc = new Map<string, number>();
  const rc = new Map<string, number>();
  const lb = new Map<string, number>();
  const rb = new Map<string, number>();
  for (const [l, row] of agg.cells) {
    const L2 = lk.has(l) ? l : OTHER;
    let dst = folded.get(L2);
    if (!dst) folded.set(L2, (dst = new Map()));
    for (const [r, v] of row) {
      const R2 = rk.has(r) ? r : OTHER;
      add(dst, R2, v);
      add(lt, L2, v);
      add(rt, R2, v);
    }
  }
  for (const [k, v] of agg.leftCounts) add(lc, lk.has(k) ? k : OTHER, v);
  for (const [k, v] of agg.rightCounts) add(rc, rk.has(k) ? k : OTHER, v);
  for (const [k, v] of agg.leftBytes) add(lb, lk.has(k) ? k : OTHER, v);
  for (const [k, v] of agg.rightBytes) add(rb, rk.has(k) ? k : OTHER, v);

  const cells: { l: string; r: string; v: number }[] = [];
  for (const [l, row] of folded) for (const [r, v] of row) cells.push({ l, r, v });

  const leftOrder = stableByValue([...lt.keys()], lt, opts.prev?.left);
  const rightOrder = orderRight(cells, leftOrder, rt, opts.prev?.right);

  // Geometry.
  const space = labelSpace(width);
  const labelL = opts.labelL ?? space.labelL;
  const labelR = opts.labelR ?? space.labelR;
  const xl = labelL;
  const xr = Math.max(xl + 40, width - labelR - BAR_W);
  const avail = Math.max(MIN_NODE, height - TOP - 6);
  // The graph stands as high as its bands call for, not as high as the page allows.
  const room = Math.min(avail, bandCap(Math.max(leftOrder.length, rightOrder.length)));
  const scale = Math.min(
    fitScale(leftOrder.map((k) => lt.get(k)!), room),
    fitScale(rightOrder.map((k) => rt.get(k)!), room),
  );

  const makeNode = (side: 0 | 1, id: string, value: number, count: number, bytes: number, members: string[] | null): LNode => ({
    key: `${side === 0 ? "L" : "R"}:${id}`,
    side,
    dim: side === 0 ? agg.left : "outbound",
    id,
    label: id === OTHER ? OTHER_LABEL : id,
    value,
    count,
    bytes,
    members,
    color: colorFor(id, side),
    x: side === 0 ? xl : xr,
    y: 0,
    h: 0,
  });
  const left = leftOrder.map((k) => makeNode(0, k, lt.get(k)!, lc.get(k) ?? 0, lb.get(k) ?? 0, k === OTHER ? L.tail : null));
  const right = rightOrder.map((k) => makeNode(1, k, rt.get(k)!, rc.get(k) ?? 0, rb.get(k) ?? 0, k === OTHER ? R.tail : null));

  const place = (col: LNode[]) => {
    const heights = col.map((n) => Math.max(MIN_NODE, n.value * scale));
    const used = heights.reduce((a, b) => a + b, 0) + NODE_GAP * Math.max(0, col.length - 1);
    let y = TOP + Math.max(0, (avail - used) / 2);
    col.forEach((n, i) => {
      n.y = y;
      n.h = heights[i]!;
      y += n.h + NODE_GAP;
    });
  };
  place(left);
  place(right);

  const lnode = new Map(left.map((n) => [n.id, n]));
  const rnode = new Map(right.map((n) => [n.id, n]));
  const lidx = new Map(leftOrder.map((k, i) => [k, i]));
  const ridx = new Map(rightOrder.map((k, i) => [k, i]));
  const links: LLink[] = cells.map((c) => ({ s: lnode.get(c.l)!, t: rnode.get(c.r)!, value: c.v, sy: 0, ty: 0, h: Math.max(1, c.v * scale) }));

  // Stack each node's links in the order of the other end, centred when a minimum-height node is taller than them.
  const stack = (col: LNode[], pick: (l: LLink) => LNode, other: (l: LLink) => number, set: (l: LLink, y: number) => void) => {
    for (const n of col) {
      const mine = links.filter((l) => pick(l) === n).sort((a, b) => other(a) - other(b));
      const span = mine.reduce((t, l) => t + l.h, 0);
      let y = n.y + Math.max(0, (n.h - span) / 2);
      for (const l of mine) {
        set(l, y);
        y += l.h;
      }
    }
  };
  stack(left, (l) => l.s, (l) => ridx.get(l.t.id)!, (l, y) => (l.sy = y));
  stack(right, (l) => l.t, (l) => lidx.get(l.s.id)!, (l, y) => (l.ty = y));
  links.sort((a, b) => lidx.get(a.s.id)! - lidx.get(b.s.id)! || ridx.get(a.t.id)! - ridx.get(b.t.id)!);

  return {
    width,
    height,
    leftDim: agg.left,
    metric: agg.metric,
    left,
    right,
    links,
    total: agg.total,
    bytes: agg.bytes,
    barW: BAR_W,
    xl,
    xr,
    labelL,
    labelR,
    top: TOP,
    order: { left: leftOrder, right: rightOrder },
  };
}

/** Crossing pairs in a finished layout. */
export function layoutCrossings(lay: Layout): number {
  const li = new Map(lay.order.left.map((k, i) => [k, i]));
  const ri = new Map(lay.order.right.map((k, i) => [k, i]));
  return countCrossings(lay.links.map((l) => ({ l: li.get(l.s.id)!, r: ri.get(l.t.id)! })));
}

// ── hit testing ──────────────────────────────────────────────────────────────────────────────────

export type Hit = { kind: "node"; node: LNode } | { kind: "link"; link: LLink };

/** The vertical span of a link's ribbon (top edge, thickness) at page x, along its S-shaped curve. */
export function ribbonAt(lay: Layout, l: LLink, px: number): number | null {
  const a = lay.xl + lay.barW;
  const b = lay.xr;
  if (px < a || px > b) return null;
  const m = (a + b) / 2;
  let lo = 0;
  let hi = 1;
  for (let i = 0; i < 24; i++) {
    const t = (lo + hi) / 2;
    const u = 1 - t;
    const x = a * u * u * u + 3 * m * t * u * u + 3 * m * t * t * u + b * t * t * t;
    if (x < px) lo = t;
    else hi = t;
  }
  const t = (lo + hi) / 2;
  const u = 1 - t;
  const w0 = u * u * u + 3 * u * u * t;
  return l.sy * w0 + l.ty * (1 - w0);
}

/** What is at (x, y): a node (its bar and its label count) or, between the bars, a link. Nodes win. */
export function hitTest(lay: Layout, x: number, y: number): Hit | null {
  for (const n of lay.left) {
    if (x >= n.x - lay.labelL && x <= n.x + lay.barW + 4 && y >= n.y - 2 && y <= n.y + n.h + 2) return { kind: "node", node: n };
  }
  for (const n of lay.right) {
    if (x >= n.x - 4 && x <= n.x + lay.barW + lay.labelR && y >= n.y - 2 && y <= n.y + n.h + 2) return { kind: "node", node: n };
  }
  for (let i = lay.links.length - 1; i >= 0; i--) {
    const l = lay.links[i]!;
    const top = ribbonAt(lay, l, x);
    if (top !== null && y >= top - 0.5 && y <= top + l.h + 0.5) return { kind: "link", link: l };
  }
  return null;
}

/** The drill step a node stands for: its value, or for the tail every value folded into it. */
export function stepFor(node: LNode, dim: Dim): Step {
  return node.members
    ? { dim, values: node.members.slice(), label: `${OTHER_LABEL} ${node.members.length} 项`, tail: node.members.length }
    : { dim, values: [node.id], label: node.label };
}

// ── the table ────────────────────────────────────────────────────────────────────────────────────

/** Newest first: open connections, then by when they ended, ties by id. Does not mutate. */
export function recent(rows: readonly Item[], limit: number): Item[] {
  return [...rows]
    .sort((a, b) => Number(b.active) - Number(a.active) || (b.active ? b.startedAt - a.startedAt : b.endedAt - a.endedAt) || (a.id < b.id ? -1 : 1))
    .slice(0, limit);
}

/** How long it lasted, or for an open one how long it has been open: the same clock as `startedAt`. */
export function formatSpan(item: Item, now: number, locale?: string): string {
  if (item.startedAt === 0) return "—";
  const ms = Math.max(0, (item.active ? now : item.endedAt) - item.startedAt);
  if (ms < 1000) return tr("flow.span.lt1", undefined, locale);
  const s = Math.round(ms / 1000);
  if (s < 60) return tr("flow.span.s", { s }, locale);
  if (s < 3600) return tr("flow.span.ms", { m: Math.floor(s / 60), s: String(s % 60).padStart(2, "0") }, locale);
  return tr("flow.span.hm", { h: Math.floor(s / 3600), m: Math.floor((s % 3600) / 60) }, locale);
}

const two = (n: number) => String(n).padStart(2, "0");

/** `14:03:09`, with the date in front when it is not today. */
export function formatClock(at: number, now: number): string {
  if (!at) return "—";
  const d = new Date(at);
  const n = new Date(now);
  const clock = `${two(d.getHours())}:${two(d.getMinutes())}:${two(d.getSeconds())}`;
  const sameDay = d.getFullYear() === n.getFullYear() && d.getMonth() === n.getMonth() && d.getDate() === n.getDate();
  return sameDay ? clock : `${two(d.getMonth() + 1)}-${two(d.getDate())} ${clock.slice(0, 5)}`;
}
