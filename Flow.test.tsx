// `nsh test`: the flow view. Pure checks of the model (conservation, bounds, ordering, drilling) run on a
// synthetic 1200-domain / 48-rule / 12-outbound history and on tiny and empty ones; the app checks open the real
// <Flow/> through src/flow/harness.tsx, which feeds the real telemetry from what the test keeps in storage.
// Drawn colours (the search field's ink under the dark theme) cannot be read back headless: they are checked on a
// real platform.
//
// Text comes from locales/flow.yml. The Chinese checks name `zh-CN` (pure functions take it as their last argument,
// the app is opened in it); the English ones name `en`, and some switch the language of an open view. The engine's
// own labels stay the data in Chinese (直连, 默认 ...): only what is shown is translated.

import { describe, expect, open, test } from "nsh/test";
import { formatBytes } from "./src/format";
import {
  aggregate,
  applyPath,
  bandCap,
  capacity,
  colorFor,
  connections,
  connectionsLong,
  countCrossings,
  DEFAULT_RANGE,
  detailParts,
  dimLabel,
  displayLabel,
  formatLatency,
  formatSpan,
  formatWeight,
  hitTest,
  inRange,
  isDirect,
  labelSpace,
  layout,
  layoutCrossings,
  leftDim,
  LINK_BUDGET,
  matches,
  normalize,
  OTHER,
  pool,
  rangeLabel,
  RANGES,
  recent,
  SOLE_HEIGHT,
  stepFor,
  stepText,
  tailLabel,
  topK,
  type Item,
  type Layout,
  type LeftDim,
  type Metric,
  type Step,
} from "./src/flow/model";
import { DARK, describe as hitText, INK, LIGHT, nodeName, onSurface, paint, paintEmpty, rgba, summarize } from "./src/flow/paint";
import { heat, heatInk, LIVE_WASH, seriesInk } from "./src/ui/heat";
import { value } from "./src/ui/palette";
import { activeTcp, flowDetail, flows as telemetryFlows, record, resetTelemetry, type FlowNetwork, type FlowStatus } from "./src/telemetry";

interface Row {
  id: string;
  startedAt: number;
  endedAt: number;
  domain: string;
  rule: string;
  policy: string;
  outbound: string;
  uploaded: number;
  downloaded: number;
  count: number;
  /** Native 1.3's optional details; rows without them are 1.2's. */
  network?: FlowNetwork;
  status?: FlowStatus;
  latencyMs?: number | null;
}

// ── data ─────────────────────────────────────────────────────────────────────────────────────────

function rng(seed: number): () => number {
  let s = seed >>> 0;
  return () => (s = (Math.imul(s, 1664525) + 1013904223) >>> 0) / 4294967296;
}

const POLICIES = ["AI 服务", "流媒体", "开发", "社交", "海外", "默认"];

/** Every domain appears at least once; the rest of the rows follow a heavy-tailed pick. */
function synthetic(now: number, o: { domains?: number; rules?: number; exits?: number; rows?: number; seed?: number; maxAge?: number } = {}): Row[] {
  const { domains = 1200, rules = 48, exits = 12, rows = 3000, seed = 7, maxAge = 12 * 60_000 } = o;
  const r = rng(seed);
  const ruleOf = Array.from({ length: domains }, () => Math.floor(Math.pow(r(), 1.6) * rules));
  const exitOf = Array.from({ length: rules }, (_, i) => (i * 5 + (r() < 0.2 ? Math.floor(r() * exits) : 0)) % exits);
  const out: Row[] = [];
  for (let i = 0; i < rows; i++) {
    const d = i < domains ? i : Math.floor(Math.pow(r(), 2.2) * domains);
    const rule = ruleOf[d]!;
    const exit = r() < 0.12 ? Math.floor(r() * exits) : exitOf[rule]!;
    const age = Math.floor(r() * maxAge);
    const up = Math.floor(200 + Math.pow(r(), 3) * 2e6);
    const down = Math.floor(500 + Math.pow(r(), 3) * 5e7);
    out.push({
      id: `c${i}`,
      startedAt: now - age - 4000,
      endedAt: i % 97 === 0 ? 0 : now - age,
      domain: `site${d}.example.com`,
      rule: rule === 0 ? "AI 服务" : `规则 ${rule}`,
      policy: POLICIES[rule % POLICIES.length]!,
      outbound: exit === 0 ? "直连" : `出口 ${exit}`,
      uploaded: up,
      downloaded: down,
      count: 1,
    });
  }
  return out;
}

const sum = (xs: readonly number[]) => xs.reduce((a, b) => a + b, 0);
const NOW = 1_800_000_000_000;

function viewOf(items: Item[], dim: LeftDim, w = 766, h = 267, prev: Layout["order"] | null = null, metric: Metric = "bytes"): Layout {
  return layout(aggregate(items, dim, metric), w, h, { prev });
}

function check(lay: Layout, expectedTotal: number): void {
  expect(sum(lay.left.map((n) => n.value))).toBe(expectedTotal);
  expect(sum(lay.right.map((n) => n.value))).toBe(expectedTotal);
  expect(sum(lay.links.map((l) => l.value))).toBe(expectedTotal);
  expect(lay.total).toBe(expectedTotal);
  for (const col of [lay.left, lay.right]) {
    for (let i = 0; i < col.length; i++) {
      const n = col[i]!;
      expect(n.y >= lay.top - 0.01).toBe(true);
      expect(n.y + n.h <= lay.height + 0.01).toBe(true);
      if (i + 1 < col.length) expect(n.y + n.h <= col[i + 1]!.y + 0.01).toBe(true);
    }
  }
  expect(lay.left.length <= capacity(lay.height)).toBe(true);
  expect(lay.right.length <= capacity(lay.height)).toBe(true);
  expect(lay.links.length <= lay.left.length * lay.right.length).toBe(true);
  expect(lay.links.length <= LINK_BUDGET).toBe(true);
  // The tail is always last, and never alone.
  for (const col of [lay.left, lay.right]) {
    const at = col.findIndex((n) => n.id === OTHER);
    if (at >= 0) {
      expect(at).toBe(col.length - 1);
      expect(col[at]!.members!.length >= 2).toBe(true);
    }
  }
}

// ── the model ────────────────────────────────────────────────────────────────────────────────────

describe("model", () => {
  test("normalize cleans rows and keeps one reading per id", () => {
    const items = normalize([
      { id: "a", startedAt: 10, endedAt: 20, domain: " a.com ", rule: "R", policy: "", outbound: "X", uploaded: 5, downloaded: 7, count: 0 },
      { id: "a", startedAt: 10, endedAt: 0, domain: "a.com", rule: "R", policy: "P", outbound: "X", uploaded: 9, downloaded: 7, count: 2 },
      { id: "b", startedAt: -1, endedAt: Number.NaN, domain: "", rule: "", policy: "", outbound: "", uploaded: -4, downloaded: Number.POSITIVE_INFINITY, count: Number.NaN },
      { id: "", startedAt: 1, endedAt: 2, domain: "x\u0000y", rule: "R", policy: "R", outbound: "O", uploaded: 1, downloaded: 1, count: 1 },
    ]);
    expect(items.length).toBe(3);
    const a = items.find((i) => i.id === "a")!;
    expect(a.active).toBe(true);
    expect(a.up).toBe(9);
    expect(a.count).toBe(2);
    expect(a.domain).toBe("a.com");
    expect(a.policy).toBe("P");
    const b = items.find((i) => i.id === "b")!;
    expect(b.bytes).toBe(0);
    expect(b.count).toBe(1);
    expect(b.domain).toBe("未知域名");
    expect(b.policy).toBe("未知规则");
    expect(items.some((i) => i.domain === "x y")).toBe(true);
    expect(normalize(null).length).toBe(0);
    expect(normalize(undefined).length).toBe(0);
  });

  test("a missing policy reads as its rule", () => {
    const [it] = normalize([{ id: "a", startedAt: 1, endedAt: 2, domain: "d", rule: "AI 服务", policy: "", outbound: "o", uploaded: 1, downloaded: 1, count: 1 }]);
    expect(it!.policy).toBe("AI 服务");
  });

  test("1200 domains, 48 rules, 12 outbounds conserve their totals and stay bounded in every dimension", () => {
    const items = normalize(synthetic(NOW));
    const total = sum(items.map((i) => i.bytes));
    expect(new Set(items.map((i) => i.domain)).size).toBe(1200);
    expect(new Set(items.map((i) => i.rule)).size).toBe(48);
    expect(new Set(items.map((i) => i.outbound)).size).toBe(12);
    for (const dim of ["policy", "rule", "domain"] as const) {
      const agg = aggregate(items, dim);
      expect(agg.total).toBe(total);
      for (const [w, h] of [[766, 267], [560, 190], [900, 340], [420, 150]] as const) {
        const lay = layout(agg, w, h);
        check(lay, total);
        // The folded tail really holds everything else.
        const kept = lay.left.filter((n) => n.id !== OTHER).map((n) => n.id);
        const tail = lay.left.find((n) => n.id === OTHER);
        if (tail) {
          expect(kept.length + tail.members!.length).toBe(agg.leftTotals.size);
          expect(tail.members!.some((m) => kept.includes(m))).toBe(false);
          expect(tail.value).toBe(sum(tail.members!.map((m) => agg.leftTotals.get(m)!)));
          expect(tail.count).toBe(sum(tail.members!.map((m) => agg.leftCounts.get(m)!)));
        } else {
          expect(kept.length).toBe(agg.leftTotals.size);
        }
        const rtail = lay.right.find((n) => n.id === OTHER);
        const rkept = lay.right.filter((n) => n.id !== OTHER).length;
        expect(rkept + (rtail ? rtail.members!.length : 0)).toBe(12);
      }
    }
  });

  test("the domain view folds the weak domains into one clickable tail with its count, within the link budget", () => {
    const items = normalize(synthetic(NOW));
    const lay = viewOf(items, "domain");
    const tail = lay.left[lay.left.length - 1]!;
    expect(tail.id).toBe(OTHER);
    expect(tail.members!.length + lay.left.length - 1).toBe(1200);
    expect(nodeName(tail, "zh-CN")).toBe(`其他 ${tail.members!.length} 项`);
    expect(lay.left.length >= 4).toBe(true);
    expect(lay.right.length >= 4).toBe(true);
    expect(lay.links.length <= LINK_BUDGET).toBe(true);
  });

  test("a dense mesh drops nodes into the tails until it is at most 35 ribbons, and the direct outbound stays its own node", () => {
    // Eight policies each reaching eleven outbounds, one of them 直连: a full mesh of 88 cells.
    const rows: Row[] = [];
    const policies = ["流媒体", "游戏", "开发服务", "Apple", "国内服务", "社交网络", "AI 服务", "默认"];
    const exits = ["SG01", "SG02", "JP01", "JP02", "US01", "HK01", "DE01", "DE02", "TW01", "KR01", "直连"];
    let n = 0;
    policies.forEach((p, i) =>
      exits.forEach((o, j) => rows.push({ id: `m${n++}`, startedAt: NOW - 9000, endedAt: NOW - 1000, domain: `d${n}.test`, rule: p, policy: p, outbound: o, uploaded: 10, downloaded: 1000 + ((i * 7 + j * 13) % 29) * 40 + (o === "直连" ? 0 : 5000 - j * 300), count: 1 })),
    );
    expect(rows.length).toBe(88);
    const items = normalize(rows);
    const total = sum(items.map((i) => i.bytes));
    const lay = viewOf(items, "policy");
    check(lay, total);
    expect(lay.links.length <= 35).toBe(true);
    expect(lay.links.length >= 12).toBe(true);
    expect(lay.right.some((x) => x.id === OTHER)).toBe(true);
    // 直连 is the weakest outbound by far, yet it keeps a node of its own and is never folded.
    const direct = lay.right.find((x) => x.id === "直连");
    expect(direct !== undefined).toBe(true);
    expect(direct!.members).toBeNull();
    expect(lay.right.find((x) => x.id === OTHER)!.members!.includes("直连")).toBe(false);
    expect(isDirect("DIRECT")).toBe(true);
    expect(isDirect("direct")).toBe(true);
    expect(isDirect("直连")).toBe(true);
    expect(isDirect("DIRECT-2")).toBe(false);
    // Fewer crossings than the old budget of eleven by eight.
    const loose = layout(aggregate(items, "policy"), 766, 267, { maxLinks: 1000 });
    expect(loose.links.length > lay.links.length).toBe(true);
    expect(layoutCrossings(lay) < layoutCrossings(loose)).toBe(true);
    // The tail still opens: what it folds is the next strongest, byte for byte.
    const tail = lay.right.find((x) => x.id === OTHER)!;
    const opened = applyPath(items, [stepFor(tail, "outbound")]);
    expect(sum(opened.map((i) => i.bytes))).toBe(tail.value);
    check(viewOf(opened, "policy"), tail.value);
    // topK pins what must stay.
    const pinned = topK(new Map([["a", 9], ["b", 8], ["c", 7], ["d", 6], ["e", 1], ["f", 0.5]]), 2, (id) => id === "f");
    expect(pinned.kept.includes("f")).toBe(true);
    expect(pinned.tail.length).toBe(3);
  });

  test("a sparse graph stays a few bands high, centred, whatever the room", () => {
    const row = (id: string, p: string, o: string, down: number): Row => ({ id, startedAt: 1, endedAt: 2, domain: id, rule: p, policy: p, outbound: o, uploaded: 0, downloaded: down, count: 1 });
    for (const [w, h] of [[766, 267], [900, 340], [560, 190]] as const) {
      const sole = viewOf(normalize([row("1", "AI 服务", "SG02", 15_000)]), "policy", w, h);
      check(sole, 15_000);
      const near = (a: number, b: number) => Math.abs(a - b) < 0.01;
      expect(near(sole.left[0]!.h, SOLE_HEIGHT)).toBe(true);
      expect(near(sole.right[0]!.h, SOLE_HEIGHT)).toBe(true);
      expect(near(sole.links[0]!.h, SOLE_HEIGHT)).toBe(true);
      // Centred in the room under the headings.
      const avail = h - sole.top - 6;
      expect(near(sole.left[0]!.y + sole.left[0]!.h / 2, sole.top + avail / 2)).toBe(true);
      expect(near(sole.right[0]!.y + sole.right[0]!.h / 2, sole.top + avail / 2)).toBe(true);
    }
    // More bands, more height, up to what the page allows.
    const heights = [1, 2, 3, 4].map((k) => {
      const rows = Array.from({ length: k }, (_, i) => row(`${i}`, `P${i}`, "O", 1000 * (k - i)));
      const lay = viewOf(normalize(rows), "policy", 766, 267);
      const span = lay.left[lay.left.length - 1]!.y + lay.left[lay.left.length - 1]!.h - lay.left[0]!.y;
      expect(span <= bandCap(k) + 0.01).toBe(true);
      return span;
    });
    for (let i = 1; i < heights.length; i++) expect(heights[i]! > heights[i - 1]!).toBe(true);
    // A rich graph is not capped below what the page offers.
    const rich = viewOf(normalize(synthetic(NOW)), "rule", 766, 267);
    const top = Math.min(...rich.left.map((n) => n.y));
    const bottom = Math.max(...rich.left.map((n) => n.y + n.h));
    expect(bottom - top > 150).toBe(true);
    expect(bandCap(1)).toBe(SOLE_HEIGHT);
  });

  test("the count metric weighs connections, so idle ones show; bytes ignores them", () => {
    const rows: Row[] = [
      { id: "1", startedAt: 1, endedAt: 2, domain: "a", rule: "A", policy: "A", outbound: "X", uploaded: 0, downloaded: 0, count: 1 },
      { id: "2", startedAt: 1, endedAt: 2, domain: "b", rule: "B", policy: "B", outbound: "Y", uploaded: 0, downloaded: 0, count: 3 },
      { id: "3", startedAt: 1, endedAt: 2, domain: "c", rule: "B", policy: "B", outbound: "X", uploaded: 100, downloaded: 400, count: 2 },
    ];
    const items = normalize(rows);
    const bytes = aggregate(items, "policy", "bytes");
    expect(bytes.total).toBe(500);
    expect(bytes.connections).toBe(6);
    expect(bytes.leftTotals.has("A")).toBe(false);
    const count = aggregate(items, "policy", "count");
    expect(count.total).toBe(6);
    expect(count.bytes).toBe(500);
    expect(count.leftTotals.get("A")).toBe(1);
    expect(count.leftTotals.get("B")).toBe(5);
    expect(count.rightTotals.get("X")).toBe(3);
    expect(count.rightTotals.get("Y")).toBe(3);
    expect(count.leftBytes.get("B")).toBe(500);
    const lay = viewOf(items, "policy", 766, 267, null, "count");
    check(lay, 6);
    expect(lay.metric).toBe("count");
    expect(lay.bytes).toBe(500);
    expect(lay.left.map((n) => n.id).join()).toBe("B,A");
    expect(lay.left.find((n) => n.id === "B")!.bytes).toBe(500);
    expect(lay.links.length).toBe(3);
    // Everything idle: nothing to weigh in bytes, a whole graph in count.
    const idle = normalize(rows.slice(0, 2));
    expect(aggregate(idle, "policy", "bytes").total).toBe(0);
    check(viewOf(idle, "policy", 766, 267, null, "count"), 4);
  });

  test("the label columns grow to what the names measure, and give way before the ribbons do", () => {
    const base = labelSpace(766);
    expect(base.labelL).toBe(161);
    expect(base.labelR).toBe(138);
    expect(labelSpace(766, 100, 100)).toEqual(base);
    const wide = labelSpace(766, 240, 200);
    expect(wide.labelL >= 240).toBe(true);
    expect(wide.labelR >= 200).toBe(true);
    // Never past what leaves the ribbons 220 points.
    for (const w of [600, 700, 766, 900]) {
      const huge = labelSpace(w, 900, 900);
      expect(w - 16 - huge.labelL - huge.labelR >= 219).toBe(true);
      expect(huge.labelL >= labelSpace(w).labelL).toBe(true);
      expect(huge.labelR >= labelSpace(w).labelR).toBe(true);
    }
    const lay = layout(aggregate(normalize(synthetic(NOW, { rows: 200, domains: 50 })), "rule"), 766, 267, { labelL: wide.labelL, labelR: wide.labelR });
    expect(lay.xl).toBe(wide.labelL);
    expect(lay.xr).toBe(766 - wide.labelR - lay.barW);
  });

  test("ordering avoids crossings: never more than sorting by size, and none when a straight layout exists", () => {
    const items = normalize(synthetic(NOW));
    for (const dim of ["policy", "rule", "domain"] as const) {
      const agg = aggregate(items, dim);
      const lay = layout(agg, 766, 267);
      // The same links with both columns simply sorted by size.
      const naiveL = [...lay.order.left];
      const naiveR = [...lay.order.right].sort((a, b) => (a === OTHER ? 1 : b === OTHER ? -1 : 0) || lay.right.find((n) => n.id === b)!.value - lay.right.find((n) => n.id === a)!.value);
      const li = new Map(naiveL.map((k, i) => [k, i]));
      const ri = new Map(naiveR.map((k, i) => [k, i]));
      const naive = countCrossings(lay.links.map((l) => ({ l: li.get(l.s.id)!, r: ri.get(l.t.id)! })));
      expect(layoutCrossings(lay) <= naive).toBe(true);
    }
    // A crossing-free arrangement exists: A→Y, B→X, C→X, with X bigger than Y overall.
    const rows: Row[] = [
      { id: "1", startedAt: 1, endedAt: 2, domain: "a", rule: "A", policy: "A", outbound: "Y", uploaded: 0, downloaded: 100, count: 1 },
      { id: "2", startedAt: 1, endedAt: 2, domain: "b", rule: "B", policy: "B", outbound: "X", uploaded: 0, downloaded: 60, count: 1 },
      { id: "3", startedAt: 1, endedAt: 2, domain: "c", rule: "C", policy: "C", outbound: "X", uploaded: 0, downloaded: 50, count: 1 },
    ];
    const lay = viewOf(normalize(rows), "policy");
    expect(lay.order.left.join()).toBe("A,B,C");
    expect(lay.order.right.join()).toBe("Y,X");
    expect(layoutCrossings(lay)).toBe(0);
  });

  test("the same rows in any order give the same picture", () => {
    const rows = synthetic(NOW, { rows: 1500 });
    const a = viewOf(normalize(rows), "rule");
    const b = viewOf(normalize([...rows].reverse()), "rule");
    expect(b.order).toEqual(a.order);
    expect(b.links.map((l) => [l.s.id, l.t.id, l.value])).toEqual(a.links.map((l) => [l.s.id, l.t.id, l.value]));
  });

  test("a small change does not reshuffle: neighbours within 10% keep their previous order", () => {
    const rows = (a: number, b: number): Row[] => [
      { id: "1", startedAt: 1, endedAt: 2, domain: "a", rule: "A", policy: "A", outbound: "X", uploaded: 0, downloaded: a, count: 1 },
      { id: "2", startedAt: 1, endedAt: 2, domain: "b", rule: "B", policy: "B", outbound: "X", uploaded: 0, downloaded: b, count: 1 },
      { id: "3", startedAt: 1, endedAt: 2, domain: "c", rule: "C", policy: "C", outbound: "X", uploaded: 0, downloaded: 10, count: 1 },
    ];
    const first = viewOf(normalize(rows(1000, 950)), "policy");
    expect(first.order.left.join()).toBe("A,B,C");
    const second = viewOf(normalize(rows(950, 1000)), "policy", 766, 267, first.order);
    expect(second.order.left.join()).toBe("A,B,C");
    // A real change does reorder.
    const third = viewOf(normalize(rows(500, 1000)), "policy", 766, 267, second.order);
    expect(third.order.left.join()).toBe("B,A,C");
  });

  test("small and empty histories lay out without a tail", () => {
    const empty = viewOf([], "policy");
    expect(empty.left.length).toBe(0);
    expect(empty.links.length).toBe(0);
    expect(empty.total).toBe(0);
    const one = viewOf(normalize([{ id: "1", startedAt: 1, endedAt: 2, domain: "a", rule: "R", policy: "P", outbound: "O", uploaded: 1, downloaded: 2, count: 1 }]), "policy");
    check(one, 3);
    expect(one.left.length).toBe(1);
    expect(one.right.length).toBe(1);
    expect(one.links.length).toBe(1);
    // Rows with no bytes carry no weight.
    const idle = viewOf(normalize([{ id: "1", startedAt: 1, endedAt: 2, domain: "a", rule: "R", policy: "P", outbound: "O", uploaded: 0, downloaded: 0, count: 3 }]), "policy");
    expect(idle.total).toBe(0);
    expect(aggregate(normalize([{ id: "1", startedAt: 1, endedAt: 2, domain: "a", rule: "R", policy: "P", outbound: "O", uploaded: 0, downloaded: 0, count: 3 }]), "policy").connections).toBe(3);
    // Eleven values fit without a tail; twelve fold the weakest two.
    const many = (n: number): Row[] =>
      Array.from({ length: n }, (_, i) => ({ id: `${i}`, startedAt: 1, endedAt: 2, domain: `d${i}`, rule: `r${i}`, policy: `p${i}`, outbound: "O", uploaded: 0, downloaded: 1000 - i, count: 1 }));
    expect(viewOf(normalize(many(11)), "policy").left.length).toBe(11);
    expect(viewOf(normalize(many(11)), "policy").left.some((n) => n.id === OTHER)).toBe(false);
    const twelve = viewOf(normalize(many(12)), "policy");
    expect(twelve.left.length).toBe(11);
    expect(twelve.left[10]!.members).toEqual(["p10", "p11"]);
    expect(topK(new Map([["a", 3], ["b", 2], ["c", 1]]), 2).tail.length).toBe(0);
  });

  test("a tall column keeps every node readable: the minimum height holds and the ribbons stay in their nodes", () => {
    const lay = viewOf(normalize(synthetic(NOW)), "domain", 766, 267);
    for (const n of [...lay.left, ...lay.right]) expect(n.h >= 12 - 0.001).toBe(true);
    for (const l of lay.links) {
      expect(l.sy >= l.s.y - 0.01).toBe(true);
      expect(l.ty >= l.t.y - 0.01).toBe(true);
    }
  });

  test("drilling a node keeps exactly its bytes; a tail drill keeps exactly the tail; steps partition the total", () => {
    const items = normalize(synthetic(NOW));
    const lay = viewOf(items, "rule");
    const total = sum(items.map((i) => i.bytes));
    let seen = 0;
    for (const n of lay.left) {
      const rows = applyPath(items, [stepFor(n, "rule")]);
      expect(sum(rows.map((r) => r.bytes))).toBe(n.value);
      seen += n.value;
    }
    expect(seen).toBe(total);
    // Reverse from an outbound: only what feeds it.
    for (const n of lay.right) {
      const rows = applyPath(items, [stepFor(n, "outbound")]);
      expect(sum(rows.map((r) => r.bytes))).toBe(n.value);
    }
    // Drill, then the next dimension, then the node: conserved all the way down.
    const policy = viewOf(items, "policy");
    const first = policy.left[0]!;
    const path: Step[] = [stepFor(first, "policy")];
    const scoped = applyPath(items, path);
    const dim = leftDim("auto", items, path);
    expect(dim).toBe("rule");
    const next = viewOf(scoped, dim);
    check(next, first.value);
    // A drill through a link keeps both ends.
    const link = policy.links[0]!;
    const through = applyPath(items, [stepFor(link.s, "policy"), stepFor(link.t, "outbound")]);
    expect(sum(through.map((r) => r.bytes))).toBe(link.value);
  });

  test("opening the tail shows the next strongest, again without losing a byte", () => {
    const items = normalize(synthetic(NOW, { domains: 400, rows: 1000 }));
    let rows = items;
    let lay = viewOf(rows, "domain");
    let guard = 0;
    const shown = new Set<string>();
    while (lay.left.some((n) => n.id === OTHER) && guard++ < 200) {
      for (const n of lay.left) {
        if (n.id === OTHER) continue;
        expect(shown.has(n.id)).toBe(false);
        shown.add(n.id);
      }
      const tail = lay.left[lay.left.length - 1]!;
      rows = applyPath(rows, [stepFor(tail, "domain")]);
      expect(sum(rows.map((r) => r.bytes))).toBe(tail.value);
      lay = viewOf(rows, "domain");
      check(lay, tail.value);
    }
    expect(guard < 200).toBe(true);
    for (const n of lay.left) shown.add(n.id);
    expect(shown.size).toBe(400);
  });

  test("the left column starts at the policy, or at the rule once the policies collapse", () => {
    const items = normalize(synthetic(NOW, { rows: 400 }));
    expect(leftDim("auto", items, [])).toBe("policy");
    expect(leftDim("rule", items, [])).toBe("rule");
    expect(leftDim("domain", items, [])).toBe("domain");
    const collapsed = items.map((i) => ({ ...i, policy: "默认" }));
    expect(leftDim("auto", collapsed, [])).toBe("rule");
    expect(leftDim("auto", [], [])).toBe("rule");
    expect(leftDim("auto", items, [{ dim: "policy", values: ["默认"], label: "默认" }])).toBe("rule");
    expect(leftDim("auto", items, [{ dim: "policy", values: ["a"], label: "a" }, { dim: "rule", values: ["b"], label: "b" }])).toBe("domain");
    expect(leftDim("domain", items, [{ dim: "domain", values: ["a"], label: "a" }])).toBe("policy");
    expect(leftDim("auto", items, [
      { dim: "policy", values: ["a"], label: "a" },
      { dim: "rule", values: ["b"], label: "b" },
      { dim: "domain", values: ["c"], label: "c" },
    ])).toBe("domain");
    // An opened tail still has its dimension to show, until one of its values is picked.
    expect(leftDim("auto", items, [{ dim: "policy", values: ["a", "b"], label: "其他 2 项" }])).toBe("policy");
    expect(leftDim("auto", items, [{ dim: "policy", values: ["a", "b"], label: "其他 2 项" }, { dim: "policy", values: ["a"], label: "a" }])).toBe("rule");
    // An outbound drill leaves the left column where it was.
    expect(leftDim("auto", items, [{ dim: "outbound", values: ["直连"], label: "直连" }])).toBe("policy");
  });

  test("only 5 分钟, 15 分钟 and 本次 are offered; open connections stay in every one, and the search works inside the range", () => {
    expect(RANGES.map((r) => rangeLabel(r.id, "zh-CN")).join()).toBe("5 分钟,15 分钟,本次");
    expect(RANGES.map((r) => r.id).join()).toBe("5m,15m,session");
    expect(DEFAULT_RANGE).toBe("15m");
    const rows: Row[] = [
      { id: "new", startedAt: NOW - 9000, endedAt: NOW - 1000, domain: "fresh.example.com", rule: "R", policy: "P", outbound: "O", uploaded: 1, downloaded: 1, count: 1 },
      { id: "recent", startedAt: NOW - 11 * 60_000, endedAt: NOW - 10 * 60_000, domain: "recent.example.com", rule: "R", policy: "P", outbound: "O", uploaded: 1, downloaded: 1, count: 1 },
      { id: "mid", startedAt: NOW - 40 * 60_000, endedAt: NOW - 30 * 60_000, domain: "middle.example.com", rule: "R", policy: "P", outbound: "O", uploaded: 1, downloaded: 1, count: 1 },
      { id: "old", startedAt: NOW - 30 * 3600_000, endedAt: NOW - 29 * 3600_000, domain: "ancient.example.com", rule: "R", policy: "P", outbound: "O", uploaded: 1, downloaded: 1, count: 1 },
      { id: "open", startedAt: NOW - 3 * 3600_000, endedAt: 0, domain: "stream.example.com", rule: "R", policy: "P", outbound: "O", uploaded: 1, downloaded: 1, count: 1 },
    ];
    const items = normalize(rows);
    const ids = (ms: number, q = "") => pool(items, NOW, ms, q).map((i) => i.id).sort().join();
    const ms = (id: string) => RANGES.find((r) => r.id === id)!.ms;
    expect(ids(ms("5m"))).toBe("new,open");
    expect(ids(ms("15m"))).toBe("new,open,recent");
    expect(ids(ms("session"))).toBe("mid,new,old,open,recent");
    // The search respects the range: it finds only what the range holds.
    expect(ids(ms("5m"), "ancient")).toBe("");
    expect(ids(ms("15m"), "middle")).toBe("");
    expect(ids(ms("session"), "ancient")).toBe("old");
    expect(ids(ms("5m"), "EXAMPLE")).toBe("new,open");
    expect(ids(ms("15m"), "EXAMPLE")).toBe("new,open,recent");
    expect(ids(ms("session"), "middle p")).toBe("mid");
    expect(ids(ms("session"), "nothing")).toBe("");
    expect(ids(ms("5m"), "stream")).toBe("open");
    expect(matches(items[0]!, "  ")).toBe(true);
    expect(inRange(items[4]!, NOW, 1)).toBe(true);
  });

  test("an open connection reads as 进行中 in one place and its elapsed time in the other", () => {
    const [open_, shut, blank] = normalize([
      { id: "o", startedAt: NOW - 75_000, endedAt: 0, domain: "a", rule: "R", policy: "P", outbound: "O", uploaded: 1, downloaded: 1, count: 1 },
      { id: "s", startedAt: NOW - 20_000, endedAt: NOW - 8_000, domain: "b", rule: "R", policy: "P", outbound: "O", uploaded: 1, downloaded: 1, count: 1 },
      { id: "b", startedAt: 0, endedAt: 0, domain: "c", rule: "R", policy: "P", outbound: "O", uploaded: 1, downloaded: 1, count: 1 },
    ]);
    expect(formatSpan(open_!, NOW, "zh-CN")).toBe("1 分 15 秒");
    expect(formatSpan(open_!, NOW + 45_000, "zh-CN")).toBe("2 分 00 秒");
    expect(formatSpan(open_!, NOW, "zh-CN").includes("进行中")).toBe(false);
    expect(formatSpan(shut!, NOW, "zh-CN")).toBe("12 秒");
    expect(formatSpan(blank!, NOW, "zh-CN")).toBe("—");
    expect(formatSpan({ ...open_!, startedAt: NOW }, NOW - 5000, "zh-CN")).toBe("<1 秒");
    expect(formatSpan({ ...open_!, startedAt: NOW - 3 * 3600_000 - 7 * 60_000 }, NOW, "zh-CN")).toBe("3 小时 7 分");
  });

  test("the table lists open connections first, then the newest ended, ties by id", () => {
    const items = normalize(synthetic(NOW, { rows: 500 }));
    const top = recent(items, 20);
    expect(top.length).toBe(20);
    const open = items.filter((i) => i.active).length;
    expect(top.slice(0, Math.min(20, open)).every((i) => i.active)).toBe(true);
    const ended = top.filter((i) => !i.active);
    for (let i = 1; i < ended.length; i++) expect(ended[i - 1]!.endedAt >= ended[i]!.endedAt).toBe(true);
    expect(recent(items, 3000).length).toBe(500);
    expect(items.length).toBe(500);
  });

  test("hit testing finds nodes, their labels and the ribbons between them", () => {
    const lay = viewOf(normalize(synthetic(NOW)), "rule");
    for (const n of lay.left) {
      const hit = hitTest(lay, n.x + 3, n.y + n.h / 2);
      expect(hit?.kind).toBe("node");
      expect(hit?.kind === "node" && hit.node.key).toBe(n.key);
      // The label to the left of the bar counts too.
      const label = hitTest(lay, n.x - 40, n.y + n.h / 2);
      expect(label?.kind === "node" && label.node.key).toBe(n.key);
    }
    for (const n of lay.right) {
      const hit = hitTest(lay, n.x + lay.barW + 30, n.y + n.h / 2);
      expect(hit?.kind === "node" && hit.node.key).toBe(n.key);
    }
    const mid = (lay.xl + lay.barW + lay.xr) / 2;
    const link = lay.links.reduce((a, b) => (b.h > a.h ? b : a));
    const hit = hitTest(lay, mid, (link.sy + link.ty) / 2 + link.h / 2);
    expect(hit?.kind).toBe("link");
    expect(hitTest(lay, 2, lay.height - 1)).toBeNull();
  });

  test("colours are stable per name", () => {
    expect(colorFor("东京", 1)).toBe(colorFor("东京", 1));
    expect(colorFor(OTHER, 0)).toBe(colorFor(OTHER, 1));
    expect(colorFor("直连", 1)).not.toBe(colorFor("东京", 1));
    expect(rgba("#ED5B34", 0.5)).toBe("rgba(237,91,52,0.5)");
  });
});

// ── the language ─────────────────────────────────────────────────────────────────────────────────

/** What the engine labels itself (engine/diagnostics.rs `format_rule_label`, `format_outbound_label`), as it labels it. */
const ENGINE_RULE_LABELS = [
  "默认", "直连", "拦截", "全局", "完整域名", "域名后缀", "域名关键词", "域名通配", "域名正则", "站点分组", "国家地区",
  "IPv4 规则", "IPv6 规则", "IP 后缀", "ASN 规则", "端口规则", "协议规则", "应用规则", "组合规则", "入站规则", "规则组", "其他规则", "未知规则",
];

describe("1.3 details: network, status, latency", () => {
  const base: Row = { id: "n1", startedAt: NOW - 9_000, endedAt: NOW - 2_000, domain: "api.example.com", rule: "域名后缀", policy: "开发", outbound: "东京", uploaded: 10, downloaded: 20, count: 1 };

  test("only allowlisted values and measured latencies are kept, nothing is inferred", () => {
    expect(flowDetail({ network: "tcp", status: "closed", latencyMs: 42.4 })).toEqual({ network: "tcp", status: "closed", latencyMs: 42 });
    for (const status of ["active", "closed", "blocked", "failed", "timeout"]) expect(flowDetail({ status }).status).toBe(status);
    expect(flowDetail({ network: "udp" })).toEqual({ network: "udp" });
    // A 1.2 row has no keys at all, and an explicit null latency is no latency.
    expect(flowDetail({})).toEqual({});
    expect(flowDetail({ latencyMs: null })).toEqual({});
    expect(flowDetail({ network: "icmp", status: "ok", latencyMs: -1 })).toEqual({});
    expect(flowDetail({ network: "TCP", status: "Closed", latencyMs: Number.NaN })).toEqual({});
    expect(flowDetail({ network: 6, status: null, latencyMs: "12" })).toEqual({});
    expect(flowDetail({ latencyMs: 0 })).toEqual({ latencyMs: 0 });

    const [legacy, full, odd] = normalize([
      base,
      { ...base, id: "n2", network: "udp", status: "timeout", latencyMs: 130 },
      { ...base, id: "n3", network: "sctp", status: "weird", latencyMs: Infinity } as unknown as Row,
    ]);
    expect([legacy!.network, legacy!.status, legacy!.latencyMs]).toEqual([null, null, null]);
    expect([full!.network, full!.status, full!.latencyMs]).toEqual(["udp", "timeout", 130]);
    expect([odd!.network, odd!.status, odd!.latencyMs]).toEqual([null, null, null]);
    // A row that ended is not called closed, and an open one not active: the status is native's word only.
    expect(legacy!.status).toBe(null);
    expect(normalize([{ ...base, id: "n4", endedAt: 0, status: "closed" }])[0]!.status).toBe("closed");
  });

  test("details read in each language, only those given, and an open row's status is not said twice", () => {
    const [legacy, full, open, zero] = normalize([
      base,
      { ...base, id: "n2", network: "tcp", status: "timeout", latencyMs: 130 },
      { ...base, id: "n3", endedAt: 0, network: "udp", status: "active", latencyMs: null },
      { ...base, id: "n4", network: "tcp", status: "closed", latencyMs: 0 },
    ]);
    expect(detailParts(legacy!, "zh-CN")).toEqual([]);
    expect(detailParts(full!, "zh-CN")).toEqual(["TCP", "超时", "130 毫秒"]);
    expect(detailParts(full!, "en")).toEqual(["TCP", "Timed out", "130 ms"]);
    expect(detailParts(open!, "zh-CN")).toEqual(["UDP"]);
    expect(detailParts(open!, "en")).toEqual(["UDP"]);
    expect(detailParts(zero!, "en")).toEqual(["TCP", "Closed", "<1 ms"]);
    expect(formatLatency(null, "en")).toBe("");
    expect(formatLatency(999, "en")).toBe("999 ms");
    expect(formatLatency(1250, "en")).toBe("1.3 s");
    expect(formatLatency(1250, "zh-CN")).toBe("1.3 秒");
    expect(formatLatency(12_345, "en")).toBe("12 s");
    for (const [status, zh, en] of [["active", "进行中", "Active"], ["closed", "已关闭", "Closed"], ["blocked", "已拦截", "Blocked"], ["failed", "失败", "Failed"], ["timeout", "超时", "Timed out"]] as const) {
      const [it] = normalize([{ ...base, endedAt: 1, status }]);
      expect(detailParts(it!, "zh-CN")).toEqual([zh]);
      expect(detailParts(it!, "en")).toEqual([en]);
    }
  });

  test("the search finds network, status and latency by the engine's word and by what the page shows", () => {
    const items = normalize([
      base,
      { ...base, id: "n2", domain: "slow.example.com", network: "udp", status: "timeout", latencyMs: 130 },
      { ...base, id: "n3", domain: "blocked.example.com", network: "tcp", status: "blocked", latencyMs: null },
    ]);
    const ids = (q: string, locale?: string) => pool(items, NOW, Infinity, q, locale).map((i) => i.id).sort();
    expect(ids("udp")).toEqual(["n2"]);
    expect(ids("UDP", "en")).toEqual(["n2"]);
    expect(ids("tcp")).toEqual(["n3"]);
    expect(ids("timeout")).toEqual(["n2"]);
    expect(ids("超时", "zh-CN")).toEqual(["n2"]);
    expect(ids("timed out", "en")).toEqual(["n2"]);
    expect(ids("已拦截", "zh-CN")).toEqual(["n3"]);
    expect(ids("tcp blocked", "en")).toEqual(["n3"]);
    expect(ids("130 ms", "en")).toEqual(["n2"]);
    expect(ids("130 毫秒", "zh-CN")).toEqual(["n2"]);
    // Legacy rows are found by what they always were found by, and never by a detail they do not have.
    expect(ids("api.example.com")).toEqual(["n1"]);
    expect(ids("closed")).toEqual([]);
  });

  test("details change no total, node or ribbon of the chart", () => {
    const plain = normalize(synthetic(NOW, { rows: 400, domains: 60 }));
    const rich = plain.map((it, i) => ({ ...it, network: (i % 3 === 0 ? "udp" : "tcp") as "udp" | "tcp", status: (["closed", "failed", "timeout", "blocked", "active"] as const)[i % 5]!, latencyMs: i % 4 === 0 ? null : i }));
    for (const dim of ["policy", "rule", "domain"] as const) {
      const a = viewOf(plain, dim);
      const b = viewOf(rich, dim);
      expect(b.order).toEqual(a.order);
      expect(b.links.map((l) => [l.s.id, l.t.id, l.value])).toEqual(a.links.map((l) => [l.s.id, l.t.id, l.value]));
      expect(b.total).toBe(a.total);
    }
  });

  test("active TCP stays the count native gave, whatever the rows say", () => {
    resetTelemetry();
    const rows = Array.from({ length: 7 }, (_, i) => ({ ...base, id: `a${i}`, endedAt: 0, network: i % 2 === 0 ? "tcp" : "udp", status: "active" })) as never[];
    record({ account: "t", state: "connected", uploaded: 0, downloaded: 0, activeTcp: 3, flows: rows });
    expect(activeTcp()).toBe(3);
    expect(telemetryFlows().length).toBe(7);
    record({ account: "t", state: "connected", uploaded: 0, downloaded: 0, activeTcp: 0, flows: rows });
    expect(activeTcp()).toBe(0);
    // Native that does not say is zero, not a count of the rows.
    record({ account: "t", state: "connected", uploaded: 0, downloaded: 0, flows: rows });
    expect(activeTcp()).toBe(0);
    resetTelemetry();
  });
});

describe("language", () => {
  test("every built-in label of the engine reads in both languages, as itself in Chinese", () => {
    for (const label of ENGINE_RULE_LABELS) {
      for (const dim of ["rule", "policy"] as const) {
        expect(displayLabel(dim, label, "zh-CN")).toBe(label);
        const en = displayLabel(dim, label, "en");
        expect(en).not.toBe(label);
        // A key a language lacks would read `en.flow.label...`.
        expect(en.startsWith("en.")).toBe(false);
        expect(/[一-龥]/.test(en)).toBe(false);
      }
    }
    expect(displayLabel("outbound", "直连", "en")).toBe("Direct");
    expect(displayLabel("outbound", "拦截", "en")).toBe("Blocked");
    expect(displayLabel("outbound", "未知出口", "en")).toBe("Unknown exit");
    expect(displayLabel("outbound", "未知出口", "zh-CN")).toBe("未知出口");
    expect(displayLabel("rule", "默认", "en")).toBe("Default");
    expect(displayLabel("rule", "域名后缀", "en")).toBe("Domain suffix");
    expect(displayLabel("rule", "IPv4 规则", "en")).toBe("IPv4 rule");
    expect(displayLabel("policy", "未知规则", "en")).toBe("Unknown rule");
    expect(displayLabel("policy", "拦截", "en")).toBe("Blocked");
    expect(displayLabel("domain", "未知域名", "en")).toBe("Unknown domain");
  });

  test("the user's own names and every other value are shown as they are, in either language", () => {
    for (const dim of ["policy", "rule", "domain", "outbound"] as const) {
      for (const name of ["AI 服务", "东京", "hk-01", "Auto", "DIRECT", "example.com", "constructor", "toString", ""]) {
        expect(displayLabel(dim, name, "en")).toBe(name);
        expect(displayLabel(dim, name, "zh-CN")).toBe(name);
      }
    }
    // A label belongs to its own dimensions: a domain or an exit that reads 默认 is only that.
    expect(displayLabel("domain", "直连", "en")).toBe("直连");
    expect(displayLabel("outbound", "默认", "en")).toBe("默认");
    expect(displayLabel("outbound", "域名后缀", "en")).toBe("域名后缀");
  });

  test("the data keeps the engine's labels: normalize, filters, drills and colours do not depend on the language", () => {
    const rows: Row[] = [
      { id: "a", startedAt: 1, endedAt: 2, domain: "github.com", rule: "默认", policy: "默认", outbound: "直连", uploaded: 100, downloaded: 900, count: 1 },
      { id: "b", startedAt: 1, endedAt: 2, domain: "example.com", rule: "AI 服务", policy: "AI 服务", outbound: "东京", uploaded: 100, downloaded: 400, count: 1 },
      { id: "c", startedAt: 1, endedAt: 2, domain: "", rule: "", policy: "", outbound: "", uploaded: 1, downloaded: 1, count: 1 },
    ];
    const items = normalize(rows);
    expect(items.map((i) => i.outbound)).toEqual(["直连", "东京", "未知出口"]);
    expect(items[2]!.domain).toBe("未知域名");
    expect(items[2]!.rule).toBe("未知规则");
    expect(isDirect("直连")).toBe(true);
    const step: Step = { dim: "outbound", values: ["直连"], label: "直连" };
    expect(applyPath(items, [step]).map((i) => i.id)).toEqual(["a"]);
    expect(stepText(step, "zh-CN")).toBe("直连");
    expect(stepText(step, "en")).toBe("Direct");
    expect(stepText({ dim: "outbound", values: ["东京"], label: "东京" }, "en")).toBe("东京");
    // A drill made from a node keeps the raw value and reads in either language.
    const lay = viewOf(items, "policy");
    const node = lay.left.find((n) => n.id === "默认")!;
    expect(nodeName(node, "zh-CN")).toBe("默认");
    expect(nodeName(node, "en")).toBe("Default");
    const drill = stepFor(node, "policy");
    expect(drill.values).toEqual(["默认"]);
    expect(drill.label).toBe("默认");
    expect(stepText(drill, "en")).toBe("Default");
    expect(applyPath(items, [drill]).map((i) => i.id)).toEqual(["a"]);
    // Colours come from the raw name, so a language never recolours a node.
    expect(lay.left.find((n) => n.id === "默认")!.color).toBe(colorFor("默认", 0));
  });

  test("the folded tail is counted in each language and drills the same values", () => {
    const lay = viewOf(normalize(synthetic(NOW)), "domain");
    const tail = lay.left[lay.left.length - 1]!;
    const n = tail.members!.length;
    expect(tailLabel(n, "zh-CN")).toBe(`其他 ${n} 项`);
    expect(tailLabel(n, "en")).toBe(`Other (${n})`);
    expect(nodeName(tail, "en")).toBe(`Other (${n})`);
    const step = stepFor(tail, "domain");
    expect(step.tail).toBe(n);
    expect(step.values.length).toBe(n);
    expect(step.label).toBe(`其他 ${n} 项`);
    expect(stepText(step, "zh-CN")).toBe(`其他 ${n} 项`);
    expect(stepText(step, "en")).toBe(`Other (${n})`);
    // leftDim reads the values, never the words: an opened tail leaves its dimension to show.
    const rows = normalize(synthetic(NOW, { rows: 400 }));
    expect(leftDim("domain", rows, [step])).toBe("domain");
    expect(leftDim("auto", rows, [step])).toBe("policy");
  });

  test("the search finds a built-in label by what the page shows, and by what the engine wrote", () => {
    const [direct, custom] = normalize([
      { id: "a", startedAt: 1, endedAt: 2, domain: "github.com", rule: "默认", policy: "默认", outbound: "直连", uploaded: 1, downloaded: 1, count: 1 },
      { id: "b", startedAt: 1, endedAt: 2, domain: "example.com", rule: "AI 服务", policy: "AI 服务", outbound: "东京", uploaded: 1, downloaded: 1, count: 1 },
    ]);
    expect(matches(direct!, "direct", "en")).toBe(true);
    expect(matches(direct!, "DEFAULT direct", "en")).toBe(true);
    expect(matches(direct!, "直连", "en")).toBe(true);
    expect(matches(direct!, "direct", "zh-CN")).toBe(false);
    expect(matches(direct!, "直连", "zh-CN")).toBe(true);
    expect(matches(custom!, "direct", "en")).toBe(false);
    expect(matches(custom!, "东京", "en")).toBe(true);
    expect(matches(custom!, "ai 服务", "en")).toBe(true);
    expect(pool([direct!, custom!], NOW, Infinity, "direct", "en").map((i) => i.id)).toEqual(["a"]);
  });

  test("weights, connections, spans, ranges and dimensions", () => {
    expect(formatWeight("count", 3, "zh-CN")).toBe("3 条");
    expect(formatWeight("count", 3, "en")).toBe("3 conn.");
    expect(formatWeight("bytes", 2048, "en")).toBe("2.00 KB");
    expect(connections(1, "en")).toBe("1 conn.");
    expect(connectionsLong(1, "zh-CN")).toBe("1 条连接");
    expect(connectionsLong(1, "en")).toBe("1 connection");
    expect(connectionsLong(2, "en")).toBe("2 connections");
    expect(connectionsLong(0, "en")).toBe("0 connections");
    expect(connectionsLong(2, "zh-CN")).toBe("2 条连接");
    expect([rangeLabel("5m", "en"), rangeLabel("15m", "en"), rangeLabel("session", "en")]).toEqual(["5 min", "15 min", "Session"]);
    expect(dimLabel("policy", "zh-CN")).toBe("策略");
    expect([dimLabel("policy", "en"), dimLabel("rule", "en"), dimLabel("domain", "en"), dimLabel("outbound", "en")]).toEqual(["Policy", "Rule", "Domain", "Exit"]);
    const [open_, shut, blank] = normalize([
      { id: "o", startedAt: NOW - 75_000, endedAt: 0, domain: "a", rule: "R", policy: "P", outbound: "O", uploaded: 1, downloaded: 1, count: 1 },
      { id: "s", startedAt: NOW - 20_000, endedAt: NOW - 8_000, domain: "b", rule: "R", policy: "P", outbound: "O", uploaded: 1, downloaded: 1, count: 1 },
      { id: "b", startedAt: 0, endedAt: 0, domain: "c", rule: "R", policy: "P", outbound: "O", uploaded: 1, downloaded: 1, count: 1 },
    ]);
    expect(formatSpan(open_!, NOW, "en")).toBe("1m 15s");
    expect(formatSpan(open_!, NOW + 45_000, "en")).toBe("2m 00s");
    expect(formatSpan(shut!, NOW, "en")).toBe("12s");
    expect(formatSpan(blank!, NOW, "en")).toBe("—");
    expect(formatSpan({ ...open_!, startedAt: NOW }, NOW - 5000, "en")).toBe("<1s");
    expect(formatSpan({ ...open_!, startedAt: NOW - 3 * 3600_000 - 7 * 60_000 }, NOW, "en")).toBe("3h 7m");
  });

  test("the graph's text, tooltips and screen-reader outline read in each language", () => {
    const rows: Row[] = [
      { id: "a", startedAt: 1, endedAt: 2, domain: "github.com", rule: "默认", policy: "默认", outbound: "直连", uploaded: 1000, downloaded: 5000, count: 1 },
      { id: "b", startedAt: 1, endedAt: 2, domain: "example.com", rule: "AI 服务", policy: "AI 服务", outbound: "东京", uploaded: 100, downloaded: 2000, count: 1 },
    ];
    const lay = viewOf(normalize(rows), "policy");
    expect(summarize(lay, "zh-CN")).toBe("策略：默认 5.86 KB，AI 服务 2.05 KB。出口：直连 5.86 KB，东京 2.05 KB");
    expect(summarize(lay, "en")).toBe("Policy: Default 5.86 KB, AI 服务 2.05 KB; Exit: Direct 5.86 KB, 东京 2.05 KB");
    const node = lay.left[0]!;
    expect(hitText({ kind: "node", node }, lay, "zh-CN")).toBe("默认  5.86 KB · 74% · 1 条连接");
    expect(hitText({ kind: "node", node }, lay, "en")).toBe("Default  5.86 KB · 74% · 1 connection");
    const link = lay.links.find((l) => l.s.id === "默认")!;
    expect(hitText({ kind: "link", link }, lay, "zh-CN")).toBe("默认 → 直连  5.86 KB · 74%");
    expect(hitText({ kind: "link", link }, lay, "en")).toBe("Default → Direct  5.86 KB · 74%");
    // By count the weights are connections, and the tooltip gives the bytes. Equal weights order by name.
    const byCount = viewOf(normalize(rows), "policy", 766, 267, null, "count");
    expect(summarize(byCount, "zh-CN")).toBe("策略：AI 服务 1 条，默认 1 条。出口：东京 1 条，直连 1 条");
    expect(summarize(byCount, "en")).toBe("Policy: AI 服务 1 conn., Default 1 conn.; Exit: 东京 1 conn., Direct 1 conn.");
    expect(hitText({ kind: "node", node: byCount.left[0]! }, byCount, "en")).toBe("AI 服务  1 conn. · 50% · 2.05 KB");
    expect(hitText({ kind: "node", node: byCount.left[0]! }, byCount, "zh-CN")).toBe("AI 服务  1 条 · 50% · 2.05 KB");
  });
});

// ── the app ──────────────────────────────────────────────────────────────────────────────────────

const SEL = {
  canvas: "id:flow-canvas",
  search: "id:flow-search",
  summary: "id:flow-summary",
  back: "id:flow-back",
  clear: "id:flow-clear",
  partial: "id:flow-partial",
  empty: "id:flow-empty",
  more: "id:flow-more",
  step: (i: number) => `id:flow-step-${i}`,
  range: (id: string) => `id:flow-range-${id}`,
  dim: (id: string) => `id:flow-dim-${id}`,
  metric: (id: string) => `id:flow-metric-${id}`,
} as const;

async function mount(rows: Row[], opts: { partial?: boolean; width?: number; height?: number; colorScheme?: "light" | "dark"; locale?: string; time?: number; fontScale?: number } = {}) {
  const store = new Map<string, string>([["flow-test", JSON.stringify({ flows: rows, partial: opts.partial === true })]]);
  const app = await open("./src/flow/harness.tsx", {
    platform: "macos",
    locale: opts.locale ?? "zh-CN",
    clock: opts.time === undefined ? null : { time: opts.time },
    width: opts.width ?? 800,
    height: opts.height ?? 580,
    colorScheme: opts.colorScheme ?? "light",
    ...(opts.fontScale === undefined ? {} : { fontScale: opts.fontScale }),
    modules: { nsh: { "Storage.getItem": (key: string) => store.get(key) ?? null } },
  });
  await app.wait(200);
  return {
    app,
    set: async (next: Row[], partial = false) => {
      store.set("flow-test", JSON.stringify({ flows: next, partial }));
      await app.wait(300);
    },
  };
}

/** The summaries a range may read at any moment between `from` and now: the app's range edge ticks every few seconds. */
function summariesIn(items: Item[], ms: number, from: number, query = ""): string[] {
  const out = new Set<string>();
  for (let t = from; t <= Date.now() + 1000; t += 500) {
    const ps = pool(items, t, ms, query);
    out.add(summaryOf(sum(ps.map((i) => i.bytes)), sum(ps.map((i) => i.count))));
  }
  return [...out];
}

const summaryOf = (bytes: number, connections: number, prefix = "") => `${prefix}${connections} 条 · ${formatBytes(bytes)}`;

type TestApp = Awaited<ReturnType<typeof open>>;

function canvasSize(app: TestApp): { width: number; height: number } {
  const l = app.layout(SEL.canvas)!;
  return { width: l.width, height: l.height };
}

/** The node order the canvas reports as text, so a test can lay the same rows out the way the app did. */
function orderOf(app: TestApp): Layout["order"] {
  const text = app.accessibility(SEL.canvas)?.description ?? "";
  const [left = "", right = ""] = text.split("。出口：");
  const names = (part: string) =>
    part
      .split("，")
      .filter(Boolean)
      .map((e) => e.replace(/ [0-9.]+ [A-Z]+$/, "").replace(/ \d+ 条$/, ""))
      .map((n) => (/^其他 \d+ 项$/.test(n) ? OTHER : n));
  return { left: names(left.slice(left.indexOf("：") + 1)), right: names(right) };
}

/** What the canvas shows now, laid out again from the same rows and order. */
function shownLayout(app: TestApp, items: Item[], dim: LeftDim, metric: Metric = "bytes"): Layout {
  const { width, height } = canvasSize(app);
  return layout(aggregate(items, dim, metric), width, height, { prev: orderOf(app) });
}

async function pressNode(app: TestApp, lay: Layout, key: string): Promise<void> {
  const n = [...lay.left, ...lay.right].find((x) => x.key === key)!;
  await app.press(SEL.canvas, { position: { x: n.side === 0 ? n.x + 3 : n.x + lay.barW + 20, y: n.y + n.h / 2 } });
}

describe("app", () => {
  test("no connections yet", async () => {
    const { app } = await mount([]);
    expect(app.texts()).toContain("暂无连接记录");
    expect(app.texts()).toContain(summaryOf(0, 0));
    expect(app.shows(SEL.canvas)).toBe(true);
    expect(app.shows(SEL.partial)).toBe(false);
    expect(app.shows(SEL.back)).toBe(false);
    expect(app.shows(SEL.clear)).toBe(false);
  });

  test("a couple of connections", async () => {
    const rows: Row[] = [
      { id: "a", startedAt: Date.now() - 9000, endedAt: Date.now() - 3000, domain: "example.com", rule: "AI 服务", policy: "AI 服务", outbound: "东京", uploaded: 1000, downloaded: 5000, count: 1 },
      { id: "b", startedAt: Date.now() - 8000, endedAt: Date.now() - 2000, domain: "github.com", rule: "开发", policy: "代理", outbound: "直连", uploaded: 100, downloaded: 2000, count: 1 },
    ];
    const { app } = await mount(rows);
    const texts = app.texts();
    expect(texts).toContain(summaryOf(8100, 2));
    expect(texts).toContain("example.com");
    expect(texts).toContain("github.com");
    expect(texts).toContain("AI 服务");
    expect(texts).toContain("东京");
    // The newest ended row is first.
    expect(texts.indexOf("github.com") < texts.indexOf("example.com")).toBe(true);
    expect(app.shows(SEL.empty)).toBe(false);
  });

  test("a heavy history: bounded table, conserved totals, drill and back", async () => {
    const rows = synthetic(Date.now());
    const items = normalize(rows);
    const total = sum(items.map((i) => i.bytes));
    const { app } = await mount(rows);
    expect(app.texts()).toContain(summaryOf(total, 3000));
    expect(app.texts()).toContain("显示最近 80 条，共 3000 条");
    // Only the 80 newest rows exist as views.
    const shown = recent(items, 80).map((r) => r.id);
    expect(shown.length).toBe(80);
    expect(app.count(`id:flow-row-${shown[0]}`)).toBe(1);
    const hidden = items.find((i) => !shown.includes(i.id))!;
    expect(app.count(`id:flow-row-${hidden.id}`)).toBe(0);

    let lay = shownLayout(app, items, "policy");
    const strongest = lay.left[0]!;
    await pressNode(app, lay, strongest.key);
    expect(app.shows(SEL.step(0))).toBe(true);
    expect(app.texts()).toContain(`策略 · ${strongest.label}`);
    // The chip's cross is a drawn icon, not a typed `✕`.
    expect(app.texts().filter((t) => t === "✕")).toHaveLength(0);
    const inside = applyPath(items, [stepFor(strongest, "policy")]);
    expect(app.texts()).toContain(summaryOf(strongest.value, sum(inside.map((i) => i.count))));

    // Next level: the rules inside that policy.
    lay = shownLayout(app, inside, "rule");
    const rule = lay.left[0]!;
    await pressNode(app, lay, rule.key);
    expect(app.shows(SEL.step(1))).toBe(true);
    expect(app.texts()).toContain(summaryOf(rule.value, sum(applyPath(inside, [stepFor(rule, "rule")]).map((i) => i.count))));

    // Back one step, then clear.
    await app.press(SEL.back);
    expect(app.shows(SEL.step(1))).toBe(false);
    expect(app.shows(SEL.step(0))).toBe(true);
    await app.press(SEL.clear);
    expect(app.shows(SEL.step(0))).toBe(false);
    expect(app.shows(SEL.back)).toBe(false);
    expect(app.texts()).toContain(summaryOf(total, 3000));
  });

  test("the folded tail opens by click, and opening again narrows it in place", async () => {
    const rows = synthetic(Date.now());
    const items = normalize(rows);
    const { app } = await mount(rows);
    await app.press(SEL.dim("domain"));
    let lay = shownLayout(app, items, "domain");
    const tail = lay.left[lay.left.length - 1]!;
    expect(tail.id).toBe(OTHER);
    expect(app.accessibility(SEL.canvas)?.description).toContain("其他 1190 项");
    await pressNode(app, lay, tail.key);
    expect(app.texts()).toContain("域名 · 其他 1190 项");
    const rest = applyPath(items, [stepFor(tail, "domain")]);
    expect(app.texts()).toContain(summaryOf(tail.value, sum(rest.map((i) => i.count))));
    // Its own tail: the chip is replaced, not stacked.
    lay = shownLayout(app, rest, "domain");
    const again = lay.left[lay.left.length - 1]!;
    expect(again.members!.length).toBe(1180);
    await pressNode(app, lay, again.key);
    expect(app.texts()).toContain("域名 · 其他 1180 项");
    expect(app.shows(SEL.step(1))).toBe(false);
    await app.press(SEL.back);
    expect(app.shows(SEL.step(0))).toBe(false);
    expect(app.texts()).toContain(summaryOf(sum(items.map((i) => i.bytes)), 3000));
  });

  test("the outbound drills in reverse", async () => {
    const rows = synthetic(Date.now());
    const items = normalize(rows);
    const { app } = await mount(rows);
    const lay = shownLayout(app, items, "policy");
    const out = lay.right[0]!;
    await pressNode(app, lay, out.key);
    expect(app.texts()).toContain(`出口 · ${out.label}`);
    const into = applyPath(items, [stepFor(out, "outbound")]);
    expect(app.texts()).toContain(summaryOf(out.value, sum(into.map((i) => i.count))));
    // The left column carries on: policies feeding that outbound, then rules.
    const inner = shownLayout(app, into, "policy");
    check(inner, out.value);
    expect(inner.right.length).toBe(1);
    await pressNode(app, inner, inner.left[0]!.key);
    expect(app.shows(SEL.step(1))).toBe(true);
  });

  test("a click on a ribbon drills both its ends", async () => {
    const rows = synthetic(Date.now());
    const items = normalize(rows);
    const { app } = await mount(rows);
    const lay = shownLayout(app, items, "policy");
    const link = lay.links.reduce((a, b) => (b.h > a.h ? b : a));
    const x = (lay.xl + lay.barW + lay.xr) / 2;
    const y = (link.sy + link.ty) / 2 + link.h / 2;
    // Ribbons cross; the one on top is the one that is hit.
    const hit = hitTest(lay, x, y);
    if (hit?.kind !== "link") throw new Error("no ribbon under the press");
    const top = hit.link;
    await app.press(SEL.canvas, { position: { x, y } });
    expect(app.shows(SEL.step(0))).toBe(true);
    expect(app.shows(SEL.step(1))).toBe(true);
    const through = applyPath(items, [stepFor(top.s, "policy"), stepFor(top.t, "outbound")]);
    expect(app.texts()).toContain(summaryOf(top.value, sum(through.map((i) => i.count))));
  });

  test("the search works inside the selected range, and the range keeps the graph and the table in step", async () => {
    const now = Date.now();
    const rows = synthetic(now, { rows: 600, domains: 100, maxAge: 12 * 60_000 }).map((r, i) =>
      i % 10 === 0 ? { ...r, id: `old${i}`, domain: `ancient${i}.example.com`, startedAt: now - 40 * 3600_000, endedAt: now - 40 * 3600_000 + 5000 } : r,
    );
    const items = normalize(rows);
    const { app } = await mount(rows);
    // The default is 15 分钟: the old rows are not in it.
    expect(app.accessibility(SEL.range(DEFAULT_RANGE))?.selected).toBe(true);
    const in15 = pool(items, Date.now(), RANGES[1]!.ms, "");
    expect(in15.length < items.length).toBe(true);
    expect(summariesIn(items, RANGES[1]!.ms, now).some((t) => app.texts().includes(t))).toBe(true);
    await app.press(SEL.range("5m"));
    expect(summariesIn(items, RANGES[0]!.ms, now).some((t) => app.texts().includes(t))).toBe(true);
    // 40 hours back is outside 5 分钟 and 15 分钟: the search does not find it there...
    const probe = items.find((i) => i.id === "old10")!;
    await app.type(SEL.search, probe.domain);
    expect(app.texts()).toContain("没有匹配的记录");
    await app.press(SEL.range("15m"));
    expect(app.texts()).toContain("没有匹配的记录");
    // ...but 本次 holds everything the client kept.
    await app.press(SEL.range("session"));
    const found = pool(items, Date.now(), Infinity, probe.domain);
    expect(found.some((i) => i.id === "old10")).toBe(true);
    expect(app.texts()).toContain(summaryOf(sum(found.map((i) => i.bytes)), sum(found.map((i) => i.count))));
    expect(app.shows(SEL.clear)).toBe(true);
    await app.type(SEL.search, "zzz-no-such");
    expect(app.texts()).toContain("没有匹配的记录");
    await app.press(SEL.clear);
    expect(app.value(SEL.search) ?? "").toBe("");
    expect(app.texts()).toContain(summaryOf(sum(items.map((i) => i.bytes)), sum(items.map((i) => i.count))));
  });

  test("ranges and the dimension chooser", async () => {
    const rows = synthetic(NOW, { rows: 800, maxAge: 3 * 3600_000 });
    expect(RANGES.length).toBe(3);
    const items = normalize(rows);
    const { app } = await mount(rows, { time: NOW });
    expect(app.count("id:flow-range-24h")).toBe(0);
    expect(app.count("id:flow-range-1h")).toBe(0);
    expect(app.count("id:flow-range-all")).toBe(0);
    for (const r of RANGES) {
      await app.press(SEL.range(r.id));
      const ps = pool(items, NOW, r.ms, "");
      expect(app.texts()).toContain(summaryOf(sum(ps.map((i) => i.bytes)), sum(ps.map((i) => i.count))));
      expect(app.accessibility(SEL.range(r.id))?.selected).toBe(true);
    }
    expect(app.accessibility(SEL.canvas)?.label).toContain("策略到出口");
    await app.press(SEL.dim("rule"));
    expect(app.accessibility(SEL.canvas)?.label).toContain("规则到出口");
    await app.press(SEL.dim("domain"));
    expect(app.accessibility(SEL.canvas)?.label).toContain("域名到出口");
    expect(app.accessibility(SEL.dim("domain"))?.selected).toBe(true);
  });

  test("the metric switch: idle connections are invisible by bytes and a whole graph by count", async () => {
    const now = Date.now();
    const idle = (id: string, rule: string, outbound: string, count: number): Row => ({ id, startedAt: now - 9000, endedAt: now - 4000, domain: `${id}.example.com`, rule, policy: rule, outbound, uploaded: 0, downloaded: 0, count });
    const rows = [idle("a", "AI 服务", "东京", 1), idle("b", "开发", "直连", 3)];
    const { app } = await mount(rows);
    expect(app.accessibility(SEL.metric("bytes"))?.selected).toBe(true);
    expect(app.accessibility(SEL.metric("count"))?.selected).toBe(false);
    expect(app.accessibility(SEL.canvas)?.description ?? "").toBe("");
    expect(app.texts()).toContain(summaryOf(0, 4));
    // The rows are listed all the same, with no bytes to show.
    expect(app.texts()).toContain("a.example.com");
    await app.press(SEL.metric("count"));
    expect(app.accessibility(SEL.metric("count"))?.selected).toBe(true);
    expect(app.shows(SEL.empty)).toBe(false);
    const description = app.accessibility(SEL.canvas)?.description ?? "";
    expect(description).toContain("AI 服务 1 条");
    expect(description).toContain("开发 3 条");
    expect(description).toContain("东京 1 条");
    expect(description).toContain("直连 3 条");
    expect(app.accessibility(SEL.canvas)?.label).toContain("共 4 条");
    // The summary keeps reading both numbers.
    expect(app.texts()).toContain(summaryOf(0, 4));
    // Back to bytes.
    await app.press(SEL.metric("bytes"));
    expect(app.accessibility(SEL.canvas)?.description ?? "").toBe("");
  });

  test("count mode over a real history keeps its totals and drills like bytes", async () => {
    const rows = synthetic(Date.now(), { rows: 400, domains: 120 });
    const items = normalize(rows);
    const { app } = await mount(rows);
    await app.press(SEL.metric("count"));
    const connections = sum(items.map((i) => i.count));
    expect(app.texts()).toContain(summaryOf(sum(items.map((i) => i.bytes)), connections));
    const agg = aggregate(items, "policy", "count");
    expect(agg.total).toBe(connections);
    const lay = shownLayout(app, items, "policy", "count");
    check(lay, connections);
    const first = lay.left[0]!;
    await pressNode(app, lay, first.key);
    const inside = applyPath(items, [stepFor(first, "policy")]);
    expect(first.value).toBe(sum(inside.map((i) => i.count)));
    expect(app.texts()).toContain(summaryOf(sum(inside.map((i) => i.bytes)), sum(inside.map((i) => i.count))));
  });

  test("an open connection says 进行中 once, with its elapsed time beside it", async () => {
    const now = Date.now();
    const rows: Row[] = [
      { id: "o1", startedAt: now - 75_000, endedAt: 0, domain: "stream.example.com", rule: "流媒体", policy: "流媒体", outbound: "东京", uploaded: 10, downloaded: 2000, count: 1 },
      { id: "o2", startedAt: now - 5_000 * 60, endedAt: 0, domain: "git.example.com", rule: "开发", policy: "开发", outbound: "直连", uploaded: 10, downloaded: 500, count: 1 },
      { id: "s1", startedAt: now - 20_000, endedAt: now - 8_000, domain: "done.example.com", rule: "开发", policy: "开发", outbound: "直连", uploaded: 10, downloaded: 500, count: 1 },
    ];
    const { app } = await mount(rows);
    const texts = app.texts();
    expect(texts.filter((t) => t === "进行中").length).toBe(2);
    expect(texts.includes("1 分 15 秒") || texts.includes("1 分 16 秒") || texts.includes("1 分 17 秒")).toBe(true);
    expect(texts.includes("12 秒")).toBe(true);
    // The elapsed time is the only thing in the duration column of an open row besides the clock label.
    expect(app.texts().filter((t) => t.includes("进行中")).length).toBe(2);
  });

  test("1.3 details show under the domain when native gave them, and a 1.2 row stays one line", async () => {
    const now = Date.now();
    const base = { startedAt: now - 20_000, rule: "域名后缀", policy: "开发", outbound: "东京", uploaded: 10, downloaded: 20, count: 1 };
    const rows: Row[] = [
      { ...base, id: "d1", endedAt: now - 8_000, domain: "old.example.com", rule: "开发", outbound: "直连" },
      { ...base, id: "d2", endedAt: now - 7_000, domain: "slow.example.com", network: "tcp", status: "timeout", latencyMs: 130 },
      { ...base, id: "d3", endedAt: now - 6_000, domain: "dns.example.com", network: "udp", status: "closed", latencyMs: null },
      { ...base, id: "d4", endedAt: 0, domain: "live.example.com", network: "tcp", status: "active", latencyMs: 42 },
      { ...base, id: "d5", endedAt: now - 5_000, domain: "bad.example.com", network: "tcp", status: "failed" },
    ];
    const { app } = await mount(rows);
    const texts = app.texts();
    expect(texts).toContain("TCP · 超时 · 130 毫秒");
    expect(texts).toContain("UDP · 已关闭");
    expect(texts).toContain("TCP · 42 毫秒");
    expect(texts).toContain("TCP · 失败");
    expect(app.shows("id:flow-detail-d1")).toBe(false);
    expect(app.shows("id:flow-detail-d2")).toBe(true);
    // Nothing was invented for the row native said nothing about, and the chart's totals are the rows' own.
    expect(texts.filter((t) => /毫秒|已关闭|超时|失败/.test(t)).length).toBe(4);
    expect(texts).toContain(summaryOf(150, 5));
    await app.type(SEL.search, "超时");
    expect(app.texts()).toContain(summaryOf(30, 1));
    await app.press(SEL.clear);
    await app.type(SEL.search, "udp");
    expect(app.texts()).toContain(summaryOf(30, 1));
    await app.press(SEL.clear);
    await app.type(SEL.search, "old.example");
    expect(app.texts()).toContain(summaryOf(30, 1));
  });

  test("the search field reads under the dark theme too", async () => {
    const rows = synthetic(Date.now(), { rows: 60, domains: 30 });
    const { app } = await mount(rows, { colorScheme: "dark" });
    expect(app.shows(SEL.search)).toBe(true);
    await app.type(SEL.search, "site1");
    expect(app.value(SEL.search)).toBe("site1");
    expect(app.shows(SEL.clear)).toBe(true);
    await app.press(SEL.clear);
    expect(app.value(SEL.search) ?? "").toBe("");
  });

  test("the partial flag shows and totals read as a lower bound", async () => {
    const rows = synthetic(Date.now(), { rows: 50, domains: 20 });
    const total = sum(normalize(rows).map((i) => i.bytes));
    const { app, set } = await mount(rows, { partial: true });
    expect(app.shows(SEL.partial)).toBe(true);
    expect(app.texts()).toContain(summaryOf(total, 50, "≥ "));
    await set(rows, false);
    expect(app.shows(SEL.partial)).toBe(false);
    expect(app.texts()).toContain(summaryOf(total, 50));
  });

  test("new rows arrive live", async () => {
    const now = Date.now();
    const rows = synthetic(now, { rows: 60, domains: 30 });
    const { app, set } = await mount(rows.slice(0, 30));
    expect(app.texts()).toContain(summaryOf(sum(normalize(rows.slice(0, 30)).map((i) => i.bytes)), 30));
    await set(rows);
    expect(app.texts()).toContain(summaryOf(sum(normalize(rows).map((i) => i.bytes)), 60));
    await set([]);
    expect(app.texts()).toContain("暂无连接记录");
  });

  test("a drill that no longer matches reads empty and clears", async () => {
    const now = Date.now();
    const rows = synthetic(now, { rows: 60, domains: 30 });
    const items = normalize(rows);
    const { app, set } = await mount(rows);
    const lay = shownLayout(app, items, "policy");
    await pressNode(app, lay, lay.left[0]!.key);
    expect(app.shows(SEL.step(0))).toBe(true);
    await set(rows.filter((r) => r.policy !== lay.left[0]!.id));
    expect(app.texts()).toContain("没有匹配的记录");
    await app.press(SEL.clear);
    expect(app.shows(SEL.step(0))).toBe(false);
  });

  test("the smallest window still lays out", async () => {
    const rows = synthetic(Date.now(), { rows: 200, domains: 80 });
    const { app } = await mount(rows, { width: 600, height: 380 });
    const l = app.layout(SEL.canvas)!;
    expect(l.width > 500).toBe(true);
    expect(l.height >= 140).toBe(true);
    const items = normalize(rows);
    expect(app.texts()).toContain(summaryOf(sum(items.map((i) => i.bytes)), 200));
    await app.setViewport(900, 640);
    expect(app.layout(SEL.canvas)!.width > 800).toBe(true);
  });
});

// ── the app in English, and changing language ────────────────────────────────────────────────────

const summaryEn = (bytes: number, count: number, prefix = "") => `${prefix}${count} conn. · ${formatBytes(bytes)}`;
const chinese = (texts: string[]) => texts.filter((t) => /[一-龥]/.test(t));

/** Two connections: one on the engine's own labels (默认 into 直连), one on the user's own names. */
function pair(now: number): Row[] {
  return [
    { id: "a", startedAt: now - 9000, endedAt: now - 3000, domain: "github.com", rule: "默认", policy: "默认", outbound: "直连", uploaded: 1000, downloaded: 5000, count: 1 },
    { id: "b", startedAt: now - 8000, endedAt: now - 2000, domain: "example.com", rule: "AI 服务", policy: "AI 服务", outbound: "东京", uploaded: 100, downloaded: 2000, count: 1 },
  ];
}

describe("app in English", () => {
  test("an empty view: every label, accessibility text and the empty canvas read in English", async () => {
    const { app } = await mount([], { locale: "en" });
    const texts = app.texts();
    expect(texts).toContain("No connections yet");
    expect(texts).toContain(summaryEn(0, 0));
    for (const word of ["Ended", "Domain", "Rule", "Exit", "Duration", "Traffic", "Policy", "Session", "Count"]) expect(texts).toContain(word);
    expect(texts).toContain("5 min");
    expect(texts).toContain("15 min");
    expect(chinese(texts)).toEqual([]);
    expect(app.accessibility(SEL.search)?.label).toBe("Search");
    expect(app.accessibility(SEL.range("5m"))?.label).toBe("5 min");
    expect(app.accessibility(SEL.dim("policy"))?.label).toBe("Policy");
    expect(app.accessibility(SEL.metric("count"))?.label).toBe("Count");
    // With nothing to tell the policies apart, the left column starts at the rule.
    expect(app.accessibility(SEL.canvas)?.label).toBe("Flow chart, Rule to exit, 0 B in total");
  });

  test("the engine's own labels read in English, a user's own names stay, and the search finds both spellings", async () => {
    const now = Date.now();
    const { app } = await mount(pair(now), { locale: "en" });
    const texts = app.texts();
    expect(texts).toContain("Default");
    expect(texts).toContain("Direct");
    expect(texts).toContain("AI 服务");
    expect(texts).toContain("东京");
    expect(texts).not.toContain("直连");
    expect(texts).not.toContain("默认");
    expect(texts).toContain(summaryEn(8100, 2));
    expect(app.accessibility(SEL.canvas)?.label).toBe("Flow chart, Policy to exit, 7.91 KB in total");
    expect(app.accessibility(SEL.canvas)?.description).toBe("Policy: Default 5.86 KB, AI 服务 2.05 KB; Exit: Direct 5.86 KB, 东京 2.05 KB");
    // `direct` finds 直连; so does the engine's own word.
    await app.type(SEL.search, "direct");
    expect(app.texts()).toContain(summaryEn(6000, 1));
    await app.press(SEL.clear);
    await app.type(SEL.search, "直连");
    expect(app.texts()).toContain(summaryEn(6000, 1));
    await app.type(SEL.search, "zzz-no-such");
    expect(app.texts()).toContain("No matching records");
    await app.press(SEL.clear);
    expect(app.texts()).toContain(summaryEn(8100, 2));
  });

  test("a drill on an engine label reads in English and filters by the engine's value", async () => {
    const now = Date.now();
    const rows = pair(now);
    const items = normalize(rows);
    const { app } = await mount(rows, { locale: "en" });
    const { width, height } = canvasSize(app);
    const lay = layout(aggregate(items, "policy"), width, height);
    await pressNode(app, lay, "L:默认");
    expect(app.shows(SEL.step(0))).toBe(true);
    expect(app.texts()).toContain("Policy · Default");
    expect(app.accessibility(SEL.step(0))?.label).toBe("Policy Default, go back to before this step");
    expect(app.texts()).toContain(summaryEn(6000, 1));
    expect(app.texts()).toContain("github.com");
    expect(app.texts()).not.toContain("example.com");
    await app.press(SEL.back);
    expect(app.shows(SEL.step(0))).toBe(false);
    // The outbound drills in reverse, by its own value too.
    await pressNode(app, lay, "R:直连");
    expect(app.texts()).toContain("Exit · Direct");
    expect(app.texts()).toContain(summaryEn(6000, 1));
  });

  test("the folded tail reads in English and opens the same values", async () => {
    const rows = synthetic(Date.now());
    const items = normalize(rows);
    const { app } = await mount(rows, { locale: "en" });
    expect(app.texts()).toContain("Showing the latest 80 of 3000");
    await app.press(SEL.dim("domain"));
    const { width, height } = canvasSize(app);
    const lay = layout(aggregate(items, "domain"), width, height);
    const tail = lay.left[lay.left.length - 1]!;
    expect(tail.id).toBe(OTHER);
    expect(app.accessibility(SEL.canvas)?.description).toContain("Other (1190)");
    await pressNode(app, lay, tail.key);
    expect(app.texts()).toContain("Domain · Other (1190)");
    const rest = applyPath(items, [stepFor(tail, "domain")]);
    expect(app.texts()).toContain(summaryEn(tail.value, sum(rest.map((i) => i.count))));
  });

  test("an open connection says Active, with its elapsed time in English", async () => {
    const now = Date.now();
    const rows: Row[] = [
      { id: "o1", startedAt: now - 75_000, endedAt: 0, domain: "stream.example.com", rule: "流媒体", policy: "流媒体", outbound: "东京", uploaded: 10, downloaded: 2000, count: 1 },
      { id: "s1", startedAt: now - 20_000, endedAt: now - 8_000, domain: "done.example.com", rule: "默认", policy: "默认", outbound: "拦截", uploaded: 10, downloaded: 500, count: 1 },
    ];
    const { app } = await mount(rows, { locale: "en" });
    const texts = app.texts();
    expect(texts.filter((t) => t === "Active").length).toBe(1);
    expect(texts.includes("1m 15s") || texts.includes("1m 16s") || texts.includes("1m 17s")).toBe(true);
    expect(texts.includes("12s")).toBe(true);
    expect(texts).toContain("Blocked");
    expect(texts).toContain("Default");
    expect([...new Set(chinese(texts))].sort()).toEqual(["东京", "流媒体"].sort());
  });

  test("the partial flag, the metric and the empty states read in English", async () => {
    const now = Date.now();
    const idle = (id: string, rule: string, outbound: string, count: number): Row => ({ id, startedAt: now - 9000, endedAt: now - 4000, domain: `${id}.example.com`, rule, policy: rule, outbound, uploaded: 0, downloaded: 0, count });
    const { app } = await mount([idle("a", "默认", "直连", 1), idle("b", "开发", "东京", 3)], { locale: "en", partial: true });
    expect(app.texts()).toContain("Partial records only");
    expect(app.texts()).toContain(summaryEn(0, 4, "≥ "));
    await app.press(SEL.metric("count"));
    const description = app.accessibility(SEL.canvas)?.description ?? "";
    expect(description).toContain("Default 1 conn.");
    expect(description).toContain("开发 3 conn.");
    expect(description).toContain("Direct 1 conn.");
    expect(app.accessibility(SEL.canvas)?.label).toBe("Flow chart, Policy to exit, 4 conn. in total");
    await app.press(SEL.range("5m"));
    await app.type(SEL.search, "nothing-here");
    expect(app.texts()).toContain("No matching records");
  });

  test("a narrow window still lays out in English", async () => {
    const rows = synthetic(Date.now(), { rows: 200, domains: 80 });
    const { app } = await mount(rows, { locale: "en", width: 600, height: 380 });
    const l = app.layout(SEL.canvas)!;
    expect(l.width > 500).toBe(true);
    expect(l.height >= 140).toBe(true);
    expect(app.texts()).toContain("Showing the latest 80 of 200");
    expect(app.accessibility(SEL.canvas)?.description ?? "").toMatch(/^Policy: .*; Exit: /);
    await app.setViewport(900, 640);
    expect(app.layout(SEL.canvas)!.width > 800).toBe(true);
  });

  test("1.3 details read in English, and the search finds them by their English names", async () => {
    const now = Date.now();
    const base = { startedAt: now - 20_000, rule: "域名后缀", policy: "开发", outbound: "东京", uploaded: 10, downloaded: 20, count: 1 };
    const rows: Row[] = [
      { ...base, id: "d1", endedAt: now - 8_000, domain: "old.example.com", rule: "开发", outbound: "直连" },
      { ...base, id: "d2", endedAt: now - 7_000, domain: "slow.example.com", network: "tcp", status: "timeout", latencyMs: 130 },
      { ...base, id: "d3", endedAt: now - 6_000, domain: "gone.example.com", network: "udp", status: "blocked" },
      { ...base, id: "d4", endedAt: 0, domain: "live.example.com", network: "tcp", status: "active", latencyMs: 1250 },
    ];
    const { app } = await mount(rows, { locale: "en" });
    const texts = app.texts();
    expect(texts).toContain("TCP · Timed out · 130 ms");
    expect(texts).toContain("UDP · Blocked");
    expect(texts).toContain("TCP · 1.3 s");
    expect(app.accessibility(SEL.search)?.label).toBe("Search");
    expect(chinese(texts).filter((t) => !["东京", "开发", "直连"].includes(t))).toEqual([]);
    await app.type(SEL.search, "timed out");
    expect(app.texts()).toContain(summaryEn(30, 1));
    await app.press(SEL.clear);
    await app.type(SEL.search, "1.3 s");
    expect(app.texts()).toContain(summaryEn(30, 1));
    await app.press(SEL.clear);
    await app.type(SEL.search, "zzz");
    expect(app.texts()).toContain("No matching records");
  });
});

describe("changing language", () => {
  test("an open view follows the system's language and back, keeping the drill, the search and the range", async () => {
    const now = Date.now();
    const rows = pair(now);
    const items = normalize(rows);
    const { app } = await mount(rows);
    expect(app.texts()).toContain("直连");
    expect(app.texts()).toContain("默认");
    expect(app.accessibility(SEL.canvas)?.label).toBe("流向图，策略到出口，共 7.91 KB");
    // Drill on 默认, in Chinese.
    const { width, height } = canvasSize(app);
    await pressNode(app, layout(aggregate(items, "policy"), width, height), "L:默认");
    expect(app.texts()).toContain("策略 · 默认");
    await app.press(SEL.range("session"));

    await app.setLocaleSettings({ languages: ["en"] });
    await app.wait(100);
    let texts = app.texts();
    expect(texts).toContain("Policy · Default");
    expect(texts).toContain("Direct");
    expect(texts).not.toContain("直连");
    expect(texts).toContain(summaryEn(6000, 1));
    expect(texts).toContain("Back");
    expect(texts).toContain("Clear");
    // With the policy settled, the left column moves on to the rules.
    expect(app.accessibility(SEL.canvas)?.label).toBe("Flow chart, Rule to exit, 5.86 KB in total");
    expect(app.accessibility(SEL.canvas)?.description).toBe("Rule: Default 5.86 KB; Exit: Direct 5.86 KB");
    expect(app.accessibility(SEL.range("session"))?.label).toBe("Session");
    // The range and the drill are the same ones.
    expect(app.accessibility(SEL.range("session"))?.selected).toBe(true);
    expect(app.shows(SEL.step(0))).toBe(true);

    await app.setLocaleSettings({ languages: ["zh-CN"] });
    await app.wait(100);
    texts = app.texts();
    expect(texts).toContain("策略 · 默认");
    expect(texts).toContain("直连");
    expect(texts).toContain("返回");
    expect(texts).toContain(summaryOf(6000, 1));
    expect(app.accessibility(SEL.canvas)?.label).toBe("流向图，规则到出口，共 5.86 KB");
    expect(app.accessibility(SEL.canvas)?.description).toBe("规则：默认 5.86 KB。出口：直连 5.86 KB");
    expect(app.accessibility(SEL.range("session"))?.label).toBe("本次");
    await app.press(SEL.clear);
    expect(app.shows(SEL.step(0))).toBe(false);
  });

  test("the details follow a change of language while the view is open", async () => {
    const now = Date.now();
    const row: Row = { id: "d1", startedAt: now - 20_000, endedAt: now - 7_000, domain: "slow.example.com", rule: "域名后缀", policy: "开发", outbound: "东京", uploaded: 10, downloaded: 20, count: 1, network: "tcp", status: "timeout", latencyMs: 130 };
    const { app } = await mount([row]);
    expect(app.texts()).toContain("TCP · 超时 · 130 毫秒");
    await app.setLocaleSettings({ languages: ["en"] });
    await app.wait(100);
    expect(app.texts()).toContain("TCP · Timed out · 130 ms");
    expect(app.texts()).not.toContain("TCP · 超时 · 130 毫秒");
    await app.setLocaleSettings({ languages: ["zh-CN"] });
    await app.wait(100);
    expect(app.texts()).toContain("TCP · 超时 · 130 毫秒");
  });

  test("a language the app does not have shows English", async () => {
    const { app } = await mount([], { locale: "fr" });
    expect(app.texts()).toContain("No connections yet");
  });
});

// ── the graph's two inks ─────────────────────────────────────────────────────────────────────────

/** A canvas that only writes down what is drawn with: fills, strokes, gradient stops, and the text drawn. */
function recorder() {
  const log = { fills: [] as string[], strokes: [] as string[], stops: [] as string[], texts: [] as string[], dash: 0 };
  const held: Record<string, unknown> = {};
  const gradient = () => ({ addColorStop: (_at: number, color: string) => void log.stops.push(color) });
  const cx = new Proxy(
    {},
    {
      get(_t, key: string) {
        if (key === "measureText") return (text: string) => ({ width: text.length * 6 });
        if (key === "createLinearGradient" || key === "createRadialGradient") return gradient;
        if (key === "fillText" || key === "strokeText") return (text: string) => void log.texts.push(`${key}:${text}`);
        if (key === "setLineDash") return (segments: number[]) => void (log.dash += segments.length > 0 ? 1 : 0);
        return key in held ? held[key] : () => {};
      },
      set(_t, key: string, value: unknown) {
        held[key] = value;
        if (key === "fillStyle" && typeof value === "string") log.fills.push(value);
        if (key === "strokeStyle" && typeof value === "string") log.strokes.push(value);
        return true;
      },
    },
  ) as unknown as Parameters<typeof paint>[0];
  return { cx, log };
}

describe("graph on a dark card", () => {
  const items = normalize(synthetic(NOW, { domains: 30, rules: 6, exits: 3, rows: 200 }));
  const lay = () => viewOf(items, "rule", 366, 220);

  test("the light ink is the default: the desktop's card is light whatever the theme", () => {
    const { cx, log } = recorder();
    paint(cx, lay(), { hit: null, pointer: null });
    expect(log.fills).toContain(INK);
    expect(log.fills).toContain(LIGHT.muted);
    expect(log.strokes).toContain(LIGHT.halo);
    expect(log.stops.some((c) => c.endsWith(",0.34)"))).toBe(true);
  });

  test("the dark ink draws no name or figure in the desktop's dark-on-light ink", () => {
    const { cx, log } = recorder();
    paint(cx, lay(), { hit: null, pointer: null, theme: DARK });
    expect(log.fills).toContain(DARK.ink);
    expect(log.fills).toContain(DARK.muted);
    expect(log.fills).not.toContain(INK);
    expect(log.fills).not.toContain(LIGHT.muted);
    expect(log.fills).toContain(DARK.heading);
    // The halo around each word is the dark card's own colour, never a white one that would glare on it.
    expect(log.strokes).toContain(DARK.halo);
    expect(log.strokes).not.toContain(LIGHT.halo);
  });

  test("the ribbons are stronger on the dark card, and a lit one is stronger still, as the design's are on light", () => {
    const rest = recorder();
    paint(rest.cx, lay(), { hit: null, pointer: null, theme: DARK });
    expect(rest.log.stops.every((c) => c.endsWith(`,${DARK.rest})`))).toBe(true);
    const l = lay();
    const lit = recorder();
    paint(lit.cx, l, { hit: { kind: "link", link: l.links[0]! }, pointer: null, theme: DARK });
    expect(lit.log.stops.some((c) => c.endsWith(`,${DARK.lit})`))).toBe(true);
    expect(lit.log.stops.some((c) => c.endsWith(`,${DARK.dim})`))).toBe(true);
    expect(DARK.rest).toBeGreaterThan(LIGHT.rest);
    expect(DARK.lit).toBeGreaterThan(LIGHT.lit);
  });

  test("the direct outbound's slate and the other deep greys are lifted so their bars do not sink into the dark card", () => {
    const l = lay();
    const direct = l.right.find((n) => n.id === "直连");
    expect(direct).toBeDefined();
    expect(DARK.bar(direct!.color)).not.toBe(direct!.color);
    expect(LIGHT.bar(direct!.color)).toBe(direct!.color);
    const { cx, log } = recorder();
    paint(cx, l, { hit: null, pointer: null, theme: DARK });
    expect(log.fills).toContain(DARK.bar(direct!.color));
    expect(log.fills).not.toContain(direct!.color);
  });

  test("every name and figure is drawn with a halo first, and wide ribbons carry the dotted course", () => {
    const { cx, log } = recorder();
    const l = lay();
    paint(cx, l, { hit: null, pointer: null, theme: DARK });
    const halo = log.texts.filter((t) => t.startsWith("strokeText:")).map((t) => t.slice("strokeText:".length));
    const text = log.texts.filter((t) => t.startsWith("fillText:")).map((t) => t.slice("fillText:".length));
    for (const n of [...l.left, ...l.right]) expect(halo.some((h) => h.includes(nodeName(n).slice(0, 2)))).toBe(true);
    expect(text.length).toBeGreaterThanOrEqual(halo.length);
    expect(log.dash).toBe(l.links.filter((k) => k.h >= 3).length);
  });
});

/** The red, green and blue of `#rrggbb`, `#rrggbbaa`, `rgb(...)` or `rgba(...)`. */
function rgbOf(color: string): number[] {
  return color.startsWith("#") ? [1, 3, 5].map((i) => parseInt(color.slice(i, i + 2), 16)) : color.match(/[\d.]+/g)!.slice(0, 3).map(Number);
}

describe("graph on a page's own surface", () => {
  const items = normalize(synthetic(NOW, { domains: 30, rules: 6, exits: 3, rows: 200 }));
  const lay = () => viewOf(items, "rule", 366, 220);
  const PAGE = { ink: "#102030", muted: "rgba(1,2,3,0.5)", card: "#336699" };

  test("the page's ink, muted ink and card color are what is drawn, over the strengths and lifted bars of the appearance", () => {
    const themed = onSurface(DARK, PAGE);
    expect(themed.ink).toBe(PAGE.ink);
    expect(themed.muted).toBe(PAGE.muted);
    expect(themed.halo).toBe(rgba(PAGE.card, 0.95));
    expect(themed.tip.ink).toBe(PAGE.ink);
    // What the surface does not say stays the appearance's own.
    expect(themed.rest).toBe(DARK.rest);
    expect(themed.heading).toBe(DARK.heading);
    expect(themed.tip.fill).toBe(DARK.tip.fill);
    expect(themed.bar("#5B6776")).toBe(DARK.bar("#5B6776"));
    const { cx, log } = recorder();
    paint(cx, lay(), { hit: null, pointer: null, theme: themed });
    expect(log.fills).toContain(PAGE.ink);
    expect(log.fills).toContain(PAGE.muted);
    expect(log.fills).toContain(themed.heading);
    expect(log.strokes).toContain(rgba(PAGE.card, 0.95));
    expect(log.fills).not.toContain(DARK.ink);
    expect(log.strokes).not.toContain(DARK.halo);
  });

  test("a card color that is not #rrggbb is the halo as it is, and the base theme is left alone", () => {
    const themed = onSurface(LIGHT, { ...PAGE, card: "rgba(9,9,9,1)" });
    expect(themed.halo).toBe("rgba(9,9,9,1)");
    expect(LIGHT.halo).toBe("rgba(255,255,255,0.95)");
    expect(LIGHT.ink).toBe(INK);
  });

  test("the page's own cards halo exactly as the appearance's did, so nothing on the phone moved", () => {
    expect(onSurface(LIGHT, { ink: "#1D1D1F", muted: "rgba(60,60,67,0.62)", card: "#FFFFFF" }).halo).toBe(LIGHT.halo);
    expect(onSurface(DARK, { ink: "rgba(255,255,255,0.92)", muted: "rgba(235,235,245,0.6)", card: "#1C1C1E" }).halo).toBe(DARK.halo);
  });

  test("the empty line is the theme's own, and it and the headings read as the card's muted ink, not a fainter grey", () => {
    for (const base of [LIGHT, DARK]) {
      const { cx, log } = recorder();
      paintEmpty(cx, 300, 200, "nothing", onSurface(base, PAGE));
      expect(log.fills).toEqual([base.empty]);
      expect(base.empty).toBe(base.muted);
      expect(base.heading).toBe(base.muted);
    }
  });

  test("a heat cell's number is white over the ramp's deep end and near-black brown over its pale end, and none on an empty cell", () => {
    expect(heatInk(null, 100)).toBeNull();
    expect(heatInk(0, 100)).toBeNull();
    expect(heatInk(10, 0)).toBeNull();
    expect(heatInk(100, 100)).toBe("#FFFFFF");
    expect(heatInk(60, 100)).toBe("#FFFFFF");
    expect(heatInk(55, 100)).toBe("#FFFFFF");
    expect(heatInk(49, 100)).toBe("#0A0402");
    expect(heatInk(35, 100)).toBe("#0A0402");
    expect(heatInk(1, 100)).toBe("#0A0402");
  });

  test("whichever ink a cell takes reads on its own fill at 4.5:1 or better, as text must, along the whole ramp", () => {
    const lum = (rgb: number[]) => {
      const [r, g, b] = rgb.map((v) => ((v / 255) <= 0.03928 ? v / 255 / 12.92 : ((v / 255 + 0.055) / 1.055) ** 2.4));
      return 0.2126 * r + 0.7152 * g + 0.0722 * b;
    };
    const channels = (color: string) => (color.startsWith("#") ? [1, 3, 5].map((i) => parseInt(color.slice(i, i + 2), 16)) : color.match(/\d+/g)!.map(Number));
    let worst = Infinity;
    for (let i = 1; i <= 400; i += 1) {
      const bytes = (i / 400) ** 2 * 100;
      const fill = lum(channels(heat(bytes, 100)));
      const ink = lum(channels(heatInk(bytes, 100)!));
      const ratio = (Math.max(fill, ink) + 0.05) / (Math.min(fill, ink) + 0.05);
      worst = Math.min(worst, ratio);
    }
    expect(worst).toBeGreaterThanOrEqual(4.5);
  });

  test("download, upload and an open connection each have a color for the light card and one for the dark", () => {
    const light = seriesInk(false);
    const dark = seriesInk(true);
    for (const k of ["down", "up", "live"] as const) expect(light[k]).not.toBe(dark[k]);
    expect(dark.up).toBe("#8FDCFF");
    expect(light.up).toBe("#0A6FD6");
    expect(light.live).toBe("#2A649E");
    expect(light.liveWash).toBe(`rgba(42,100,158,${LIVE_WASH})`);
    expect(dark.liveWash).toBe(`rgba(143,220,255,${LIVE_WASH})`);
  });

  test("a chip written in the live color reads at 4.5:1 on its own wash over the page and a card, in both appearances", () => {
    for (const scheme of ["light", "dark"] as const) {
      const live = seriesInk(scheme === "dark").live;
      const wash = seriesInk(scheme === "dark").liveWash;
      expect(live).toBe(value(scheme, "live"));
      expect(wash).toBe(`rgba(${rgbOf(live).join(",")},${LIVE_WASH})`);
      // The wash is laid over the ground it is really drawn on (the page and a card), then the ink over both.
      const w = wash.match(/[\d.]+/g)!.map(Number);
      const lum = (rgb: number[]) => {
        const [r, g, b] = rgb.map((v) => (v / 255 <= 0.03928 ? v / 255 / 12.92 : ((v / 255 + 0.055) / 1.055) ** 2.4));
        return 0.2126 * r + 0.7152 * g + 0.0722 * b;
      };
      const a = lum(rgbOf(live));
      for (const ground of ["background", "card"] as const) {
        const base = rgbOf(value(scheme, ground));
        const under = base.map((c, i) => c * (1 - w[3]) + w[i] * w[3]);
        const b = lum(under);
        expect((Math.max(a, b) + 0.05) / (Math.min(a, b) + 0.05)).toBeGreaterThanOrEqual(4.5);
      }
    }
  });
});

// ── the page follows the system's appearance ────────────────────────────────────────────────────

/** A color of the theme as the test reads it from a view or a span: `#rrggbbaa`, lower case. */
function seen(css: string): string {
  const nums = css.startsWith("#") ? [...rgbOf(css), css.length === 9 ? parseInt(css.slice(7, 9), 16) / 255 : 1] : [...rgbOf(css), Number(css.match(/[\d.]+/g)![3] ?? 1)];
  return "#" + nums.map((n, i) => Math.round(i === 3 ? n * 255 : n).toString(16).padStart(2, "0")).join("");
}
const token = (scheme: "light" | "dark", name: Parameters<typeof value>[1]) => seen(value(scheme, name));

describe("the page follows the system's appearance", () => {
  const rows = () => synthetic(Date.now(), { rows: 40, domains: 12 });

  for (const scheme of ["light", "dark"] as const) {
    const other = scheme === "light" ? "dark" : "light";

    test(`${scheme}: the sheet, the cards, the summary and the table's inks are the appearance's, and follow it live`, async () => {
      const { app } = await mount(rows(), { colorScheme: scheme, partial: true });
      const readings = () => [
        app.viewStyle("id:flow")?.backgroundColor,
        app.viewStyle("id:flow-graph")?.backgroundColor,
        app.viewStyle("id:flow-table")?.backgroundColor,
        app.spanStyle("text:≥ 40 条").color,
        app.spanStyle("id:flow-partial >> text:仅部分记录").color,
        app.viewStyle("id:flow-partial")?.backgroundColor,
        app.spanStyle("id:flow-table >> text:域名").color,
        app.spanStyle("id:flow-range-15m >> text:15 分钟").color,
        app.spanStyle("id:flow-range-5m >> text:5 分钟").color,
      ];
      const expected = (s: "light" | "dark") => [
        token(s, "background"),
        token(s, "card"),
        token(s, "card"),
        token(s, "paper-muted"),
        token(s, "live"),
        seen(`rgba(${rgbOf(value(s, "live")).join(",")},${LIVE_WASH})`),
        token(s, "paper-muted"),
        token(s, "thumb-ink"),
        token(s, "paper-ink"),
      ];
      expect(readings()).toEqual(expected(scheme));
      await app.setColorScheme(other);
      expect(readings()).toEqual(expected(other));
      await app.setColorScheme(scheme);
      expect(readings()).toEqual(expected(scheme));
    });

    test(`${scheme}: flipping the appearance leaves the graph, the table, the numbers and the search as they were`, async () => {
      const { app } = await mount(rows(), { colorScheme: scheme });
      await app.type(SEL.search, "site1");
      const before = { summary: app.texts().filter((t) => / 条 · /.test(t)), description: app.accessibility(SEL.canvas)?.description, search: app.value(SEL.search), rows: app.texts().length };
      await app.setColorScheme(other);
      await app.wait(100);
      expect(app.texts().filter((t) => / 条 · /.test(t))).toEqual(before.summary);
      expect(app.accessibility(SEL.canvas)?.description).toBe(before.description);
      expect(app.value(SEL.search)).toBe(before.search);
      expect(app.texts().length).toBe(before.rows);
    });
  }

  test("the graph is drawn in the inks and the card the page is written with, so it cannot drift from them", () => {
    for (const scheme of ["light", "dark"] as const) {
      const base = scheme === "dark" ? DARK : LIGHT;
      const themed = onSurface(base, { ink: value(scheme, "paper-ink"), muted: value(scheme, "paper-muted"), card: value(scheme, "card") });
      expect(themed.ink).toBe(value(scheme, "paper-ink"));
      expect(themed.muted).toBe(value(scheme, "paper-muted"));
      // The halo around each word is the card's own color, as the base theme's was.
      expect(themed.halo).toBe(base.halo);
      expect(themed.tip.ink).toBe(value(scheme, "paper-ink"));
    }
  });
});

describe("the header's controls: the time range, the dimension and the metric", () => {
  const box = (app: TestApp, id: string) => {
    const l = app.layout(`id:${id}`);
    if (!l) throw new Error(`${id} has no layout`);
    return { ...l, right: l.x + l.width, bottom: l.y + l.height, mid: l.y + l.height / 2 };
  };
  const chosen = (app: TestApp, group: string, ids: readonly string[]) => ids.filter((id) => app.accessibility(`id:${group}-${id}`)?.selected === true).join();

  for (const locale of ["en", "zh-CN"]) {
    for (const width of [800, 1000]) {
      test(`${locale} at ${width} wide: the search field, the range and the dimension share one row, each tab as wide as its own label asks`, async () => {
        const { app } = await mount([], { locale, width });
        const search = box(app, "flow-search");
        const range = box(app, "flow-range");
        const dim = box(app, "flow-dim");
        // One row, in order, inside the page's 16 point margin; the field keeps more than its basis.
        expect(range.x >= search.right).toBe(true);
        expect(dim.x >= range.right).toBe(true);
        expect(dim.right <= width - 16 + 0.5).toBe(true);
        expect(Math.abs(range.mid - search.mid) < 1 && Math.abs(dim.mid - search.mid) < 1).toBe(true);
        expect(search.width >= 200).toBe(true);
        // The tabs are laid side by side inside their track, none over another.
        for (const [group, ids] of [["flow-range", ["5m", "15m", "session"]], ["flow-dim", ["policy", "rule", "domain"]], ["flow-metric", ["bytes", "count"]]] as const) {
          const track = box(app, group);
          let edge = track.x;
          for (const id of ids) {
            const tab = box(app, `${group}-${id}`);
            expect(tab.x >= edge - 0.5 && tab.right <= track.right + 0.5).toBe(true);
            edge = tab.right;
          }
        }
        // A tab is its label's width (the chosen one's heavier weight included), not a share of the track: a longer label has the wider tab.
        // 5 min / 15 min / Session, and 5 分钟 / 15 分钟 / 本次, differ in length; the tabs differ with them.
        const [w5, w15, wSession] = ["5m", "15m", "session"].map((id) => box(app, `flow-range-${id}`).width);
        expect(w15 > w5).toBe(true);
        expect(locale === "en" ? wSession > w15 : wSession < w5).toBe(true);
      });
    }
  }

  for (const locale of ["en", "zh-CN"]) {
    test(`${locale} in a narrow window at a large text size: the controls drop to a line under the field, whole, never over it or out of the window`, async () => {
      for (const fontScale of [1, 1.6]) {
        const { app } = await mount([], { locale, width: 600, height: 580, fontScale });
        const search = box(app, "flow-search");
        const boxes = [box(app, "flow-range"), box(app, "flow-dim")];
        for (const b of boxes) {
          expect(b.right <= 600 - 16 + 0.5).toBe(true);
          expect(b.x >= search.right || b.y >= search.bottom).toBe(true);
        }
        const [range, dim] = boxes;
        expect(dim.y >= range.bottom || range.y >= dim.bottom || dim.x >= range.right).toBe(true);
        expect(search.width >= 200).toBe(true);
      }
    });
  }

  test("a new window's Tab chain: the field, the range, the dimension and the metric, each moved by the arrow keys and by Home and End", async () => {
    const { app } = await mount([], { locale: "en" });
    // Nothing was focused: the first Tab lands on the search field (a key typed goes into it).
    await app.keyboard.press("tab");
    await app.keyboard.press("s");
    expect(app.value(SEL.search)).toBe("s");
    await app.clear(SEL.search);
    // Second Tab: the chosen range tab (15 min). Left, End, Home and Right move the choice.
    await app.keyboard.press("tab");
    await app.keyboard.press("left");
    expect(chosen(app, "flow-range", ["5m", "15m", "session"])).toBe("5m");
    await app.keyboard.press("end");
    expect(chosen(app, "flow-range", ["5m", "15m", "session"])).toBe("session");
    await app.keyboard.press("home");
    await app.keyboard.press("right");
    expect(chosen(app, "flow-range", ["5m", "15m", "session"])).toBe("15m");
    // With nothing to tell the policies apart the dimension starts at the rule, so Right goes on to the domain.
    await app.keyboard.press("tab");
    expect(chosen(app, "flow-dim", ["policy", "rule", "domain"])).toBe("rule");
    await app.keyboard.press("right");
    expect(chosen(app, "flow-dim", ["policy", "rule", "domain"])).toBe("domain");
    await app.keyboard.press("tab");
    await app.keyboard.press("right");
    expect(chosen(app, "flow-metric", ["bytes", "count"])).toBe("count");
    // Shift+Tab walks back: to the dimension and on to the range.
    await app.keyboard.press("shift+tab");
    await app.keyboard.press("left");
    expect(chosen(app, "flow-dim", ["policy", "rule", "domain"])).toBe("rule");
  });
});

describe("the table's columns at a larger type size", () => {
  // The columns are fixed in points and their text grows with the type size: each is widened by the factor (a clock, `22:40:23`, was
  // cut to `22:4…` at 1.5 in a 600 wide window), and the rule and duration columns wait for the width that factor asks for.
  const cases = [
    { fontScale: 1, width: 800, ended: 76, rule: true, duration: true },
    { fontScale: 1, width: 650, ended: 62, rule: true, duration: false },
    { fontScale: 1, width: 600, ended: 62, rule: false, duration: false },
    { fontScale: 1.5, width: 600, ended: 93, rule: false, duration: false },
    { fontScale: 1.5, width: 1000, ended: 93, rule: true, duration: false },
    { fontScale: 1.5, width: 1200, ended: 114, rule: true, duration: true },
  ];
  for (const c of cases) {
    test(`English at ${c.width} wide, text size ${c.fontScale}: the Ended column is ${c.ended}, the Traffic column ${Math.round(72 * c.fontScale)}, the rule ${c.rule ? "shown" : "left out"} and the duration ${c.duration ? "shown" : "left out"}`, async () => {
      const { app } = await mount([], { locale: "en", width: c.width, height: 580, fontScale: c.fontScale });
      const head = (word: string) => app.layout(`id:flow-table >> text:${word}`);
      const ended = head("Ended")!;
      const domain = head("Domain")!;
      const traffic = head("Traffic")!;
      // The gap between two columns is 12; the domain starts where the Ended column and its gap end.
      expect(domain.x - ended.x).toBe(c.ended + 12);
      expect(Math.round(traffic.width)).toBe(Math.round(72 * c.fontScale));
      expect(app.count("id:flow-table >> text:Rule") > 0).toBe(c.rule);
      expect(app.count("id:flow-table >> text:Duration") > 0).toBe(c.duration);
      // The last column ends inside the table, and the domain keeps some room.
      expect(traffic.x + traffic.width <= c.width - 16).toBe(true);
      expect(head("Exit")!.x - domain.x >= 60).toBe(true);
    });
  }
});
