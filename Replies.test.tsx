// `nsh test` for which answers of native may change what the client shows: answers that come in any order,
// from before a session change, or that repeat what is already shown. First the rules on their own (src/replies.ts,
// src/readings.ts, the lists in src/telemetry.ts), then the iPhone client opened against a fake native whose answers
// the test holds back and releases in the order it chooses. Every address and account here is synthetic.

import { beforeEach, describe, expect, open, test } from "nsh/test";
import { baselineId, parseFlows, parseHours, readLists, scopeOf, type Held } from "./src/readings";
import type { NativeControlErrorKind } from "dingo-native";
import { createGate, isPermanent, reuse, shallowEqual, stampOf } from "./src/replies";
import { flows, hourly, record, resetTelemetry, series } from "./src/telemetry";

const stamp = (requestId: number, sessionEpoch = 0, errorKind: NativeControlErrorKind | null = null) => ({ requestId, sessionEpoch, errorKind });

describe("the order of replies", () => {
  test("ids and epochs that are missing or not whole numbers read as not said", () => {
    expect(stampOf({})).toEqual(stamp(0, 0));
    expect(stampOf({ requestId: 0, sessionEpoch: -3, errorKind: "" })).toEqual(stamp(0, 0));
    expect(stampOf({ requestId: 1.5, sessionEpoch: "7", errorKind: 4 })).toEqual(stamp(0, 0));
    // A kind this client does not know (a newer native, or a name from the prototype chain) is not said either.
    expect(stampOf({ requestId: 2, sessionEpoch: 1, errorKind: "futureKind" })).toEqual(stamp(2, 1));
    expect(stampOf({ requestId: 2, sessionEpoch: 1, errorKind: "constructor" })).toEqual(stamp(2, 1));
    expect(stampOf({ requestId: 12, sessionEpoch: 3, errorKind: "network" })).toEqual(stamp(12, 3, "network"));
  });

  test("an older request never covers a newer one, whichever way it comes", () => {
    const gate = createGate();
    expect(gate.check(stamp(5), "poll", false)).toBe("take");
    gate.commit(stamp(5));
    expect(gate.check(stamp(4), "poll", false)).toBe("drop");
    // The answer to a user action is not thrown away: its error still shows, its state does not.
    expect(gate.check(stamp(4), "action", false)).toBe("keep");
    expect(gate.check(stamp(5), "poll", false)).toBe("take");
    expect(gate.check(stamp(6), "poll", false)).toBe("take");
  });

  test("a reply from before a session change is old, a reply that opens one is not", () => {
    const gate = createGate();
    gate.commit(stamp(3, 7));
    expect(gate.check(stamp(0, 6), "poll", false)).toBe("drop");
    // An action's answer of another session is not shown either: its error would stand against the new account.
    expect(gate.check(stamp(0, 6), "action", false)).toBe("drop");
    expect(gate.check(stamp(0, 6), "action", true)).toBe("drop");
    expect(gate.check(stamp(0, 7), "poll", false)).toBe("take");
    expect(gate.check(stamp(9, 8), "poll", false)).toBe("take");
    expect(gate.commit(stamp(9, 8))).toBe(true);
    expect(gate.commit(stamp(10, 8))).toBe(false);
  });

  test("the first epoch seen is not a change of session", () => {
    const gate = createGate();
    expect(gate.commit(stamp(1, 5))).toBe(false);
  });

  test("a failure that names no session does not replace the state of a known one", () => {
    const gate = createGate();
    gate.commit(stamp(2, 4));
    expect(gate.check(stamp(3, 0), "poll", true)).toBe("keep");
    expect(gate.check(stamp(3, 0), "poll", false)).toBe("take");
    expect(gate.check(stamp(3, 4), "poll", true)).toBe("take");
  });

  test("native saying the session is stale ends a poll and an action alike", () => {
    const gate = createGate();
    expect(gate.check(stamp(1, 0, "staleSession"), "poll", true)).toBe("drop");
    expect(gate.check(stamp(1, 0, "staleSession"), "action", true)).toBe("drop");
  });

  test("an action's late answer of the same session still keeps its error", () => {
    const gate = createGate();
    gate.commit(stamp(8, 4));
    expect(gate.check(stamp(7, 4, "engine"), "action", true)).toBe("keep");
    expect(gate.check(stamp(7, 4, "engine"), "poll", true)).toBe("drop");
    expect(gate.session()).toBe(4);
  });

  test("only what no retry undoes is permanent", () => {
    for (const kind of ["revoked", "expired", "unauthorized", "unconfigured", "invalidRequest"] as const) expect(isPermanent(kind)).toBe(true);
    for (const kind of ["network", "server", "engine", "internal", "cancelled", "staleSession", null] as const) expect(isPermanent(kind)).toBe(false);
  });

  test("replies of a native without ids are all taken, as they always were", () => {
    const gate = createGate();
    for (const origin of ["poll", "action"] as const) {
      expect(gate.check(stamp(0), origin, false)).toBe("take");
      expect(gate.check(stamp(0), origin, true)).toBe("take");
    }
    gate.commit(stamp(0));
    expect(gate.check(stamp(0), "poll", true)).toBe("take");
  });

  test("reset forgets what was seen", () => {
    const gate = createGate();
    gate.commit(stamp(50, 9));
    gate.reset();
    expect(gate.check(stamp(1, 1), "poll", false)).toBe("take");
  });
});

describe("lists that did not change", () => {
  test("equal records are equal, any other difference counts", () => {
    expect(shallowEqual({ a: 1, b: "x", c: null }, { a: 1, b: "x", c: null })).toBe(true);
    expect(shallowEqual({ a: 1, b: "x" }, { a: 1, b: "y" })).toBe(false);
    expect(shallowEqual({ a: 1 }, { a: 1, b: undefined })).toBe(false);
    expect(shallowEqual({ a: Number.NaN }, { a: Number.NaN })).toBe(true);
  });

  test("a list equal to the one before is that list; a changed one keeps the items that did not change", () => {
    const same = (a: { n: number }, b: { n: number }) => a.n === b.n;
    const before = [{ n: 1 }, { n: 2 }, { n: 3 }];
    expect(reuse([{ n: 1 }, { n: 2 }, { n: 3 }], before, same)).toBe(before);
    const grown = reuse([{ n: 1 }, { n: 2 }, { n: 3 }, { n: 4 }], before, same);
    expect(grown).not.toBe(before);
    expect(grown[1]).toBe(before[1]);
    expect(grown.length).toBe(4);
    const edited = reuse([{ n: 1 }, { n: 9 }, { n: 3 }], before, same);
    expect(edited[0]).toBe(before[0]);
    expect(edited[1]).not.toBe(before[1]);
    expect(edited[2]).toBe(before[2]);
    expect(reuse([{ n: 1 }], null, same).length).toBe(1);
  });

  test("hours: kept in order, sorted when they are not, one per hour, and the same list again is the same list", () => {
    const HOUR = 3_600_000;
    const raw = [
      { at: 10 * HOUR, uploaded: 1, downloaded: 2 },
      { at: 11 * HOUR, uploaded: 3, downloaded: 4 },
    ];
    const first = parseHours(raw, null)!;
    expect(first).toEqual(raw);
    expect(parseHours(raw.map((h) => ({ ...h })), first)).toBe(first);
    expect(parseHours([raw[1], raw[0], { ...raw[0], uploaded: 7 }, null, { at: 0 }, "x"], null)).toEqual([
      { at: 10 * HOUR, uploaded: 7, downloaded: 2 },
      { at: 11 * HOUR, uploaded: 3, downloaded: 4 },
    ]);
    expect(parseHours(undefined, first)).toBeNull();
    const grown = parseHours([...raw, { at: 12 * HOUR, uploaded: 5, downloaded: 6 }], first)!;
    expect(grown).not.toBe(first);
    expect(grown[0]).toBe(first[0]);
    expect(grown.length).toBe(3);
  });

  test("flows: rows without an id are dropped, repeated rows are the rows already shown", () => {
    const row = (id: string, downloaded = 100) => ({ id, startedAt: 1, endedAt: 0, domain: "a.example", rule: "MATCH", policy: "Proxy", outbound: "n", uploaded: 1, downloaded, count: 1 });
    const first = parseFlows([row("a"), row("b"), { ...row("c"), id: "" }, 7], null)!;
    expect(first.map((f) => f.id)).toEqual(["a", "b"]);
    expect(parseFlows([row("a"), row("b")], first)).toBe(first);
    const moved = parseFlows([row("a"), row("b", 250)], first)!;
    expect(moved).not.toBe(first);
    expect(moved[0]).toBe(first[0]);
    expect(moved[1].downloaded).toBe(250);
  });
});

describe("telemetry that is told the same again", () => {
  beforeEach(() => resetTelemetry());
  const T0 = Date.UTC(2026, 2, 18, 10, 0, 0);
  const HOUR = 3_600_000;
  const hours = () => [
    { at: T0 - HOUR, uploaded: 10, downloaded: 20 },
    { at: T0, uploaded: 30, downloaded: 40 },
  ];
  const rows = () => [{ id: "a", startedAt: 1, endedAt: 0, domain: "a.example", rule: "MATCH", policy: "Proxy", outbound: "n", uploaded: 1, downloaded: 2, count: 1 }];
  const at = (uploaded: number, downloaded: number, extra: Partial<Parameters<typeof record>[0]> = {}) => ({
    account: "me@example.com",
    state: "connected",
    uploaded,
    downloaded,
    connectedAt: T0,
    ...extra,
  });

  test("hours and connections equal to those shown stay the very same lists, while the byte counts and the series go on", () => {
    record(at(0, 0, { hours: hours(), flows: rows() }), T0);
    const shownHours = hourly();
    const shownFlows = flows();
    record(at(1000, 5000, { hours: hours(), flows: rows() }), T0 + 2000);
    expect(hourly()).toBe(shownHours);
    expect(flows()).toBe(shownFlows);
    const points = series();
    expect(points.length).toBe(1);
    expect(points[0].down).toBe(2500);
    record(at(1000, 5000, { hours: hours(), flows: rows() }), T0 + 4000);
    expect(series().length).toBe(2);
    record(at(1000, 5000, { hours: [...hours(), { at: T0 + HOUR, uploaded: 1, downloaded: 1 }], flows: rows() }), T0 + 6000);
    expect(hourly()).not.toBe(shownHours);
    expect(hourly().length).toBe(3);
    expect(flows()).toBe(shownFlows);
  });

  test("hours counted here are made again only when a byte was added", () => {
    record(at(0, 0), T0);
    record(at(0, 1000), T0 + 2000);
    const counted = hourly();
    expect(counted.length).toBe(1);
    record(at(0, 1000), T0 + 4000);
    expect(hourly()).toBe(counted);
    record(at(0, 3000), T0 + 6000);
    expect(hourly()[0].downloaded).toBe(3000);
  });

  test("a new sign-in session starts the traffic over even as the same account on the same service", () => {
    record(at(0, 0, { epoch: 3, hours: hours() }), T0);
    record(at(1000, 6000, { epoch: 3 }), T0 + 2000);
    expect(series().length).toBe(1);
    // Signed in again: the counters start low. Neither a series nor a baseline of the session before may carry over.
    record(at(0, 100, { epoch: 4, connectedAt: T0 + 5000, hours: [] }), T0 + 4000);
    expect(series().length).toBe(0);
    expect(hourly()).toEqual([]);
    record(at(0, 2100, { epoch: 4, connectedAt: T0 + 5000 }), T0 + 6000);
    expect(series().length).toBe(1);
    expect(series()[0].down).toBe(1000);
  });

  test("an epoch that is not said changes nothing", () => {
    record(at(0, 0, { epoch: 3 }), T0);
    record(at(0, 4000, { epoch: 3 }), T0 + 2000);
    record(at(0, 6000), T0 + 4000);
    record(at(0, 8000, { epoch: 0 }), T0 + 6000);
    expect(series().length).toBe(3);
  });

  test("another service, like another account, starts the figures over", () => {
    record(at(0, 0, { scope: "https://one.example", hours: hours() }), T0);
    record(at(0, 4000, { scope: "https://one.example" }), T0 + 2000);
    expect(series().length).toBe(1);
    record(at(0, 4000, { scope: "https://two.example", hours: [] }), T0 + 4000);
    expect(series().length).toBe(0);
    expect(hourly()).toEqual([]);
    // No scope given (the callers that never had one): nothing changes.
    record(at(0, 4000), T0 + 6000);
    expect(series().length).toBe(1);
  });
});

describe("lists native leaves out", () => {
  const HOUR = 3_600_000;
  const hour = { at: 10 * HOUR, uploaded: 1, downloaded: 2 };
  const row = { id: "r1", startedAt: 1, endedAt: 0, domain: "example.org", rule: "MATCH", policy: "Proxy", outbound: "node-a", uploaded: 1, downloaded: 2, count: 1 };
  const scope = scopeOf("me@example.com", "https://dingo.example.com", "key", 3);
  const held: Held = { id: 11, scope };
  const have = () => ({ hours: parseHours([hour], null), flows: parseFlows([row], null) });
  const left = { baseline: 11, reuse: 11 };

  test("a list is left out only for the baseline that was asked with, held, and made for the same sign-in", () => {
    const before = have();
    const quiet = readLists(left, before, 11, held, scope, 3)!;
    // The lists held are handed back as they are: nothing was read, nothing was built.
    expect(quiet.hours).toBe(before.hours);
    expect(quiet.flows).toBe(before.flows);
    expect(quiet.held).toEqual({ id: 11, scope });
    const grown = readLists({ ...left, baseline: 12, flows: [row, { ...row, id: "r2" }] }, before, 11, held, scope, 3)!;
    expect(grown.hours).toBe(before.hours);
    expect(grown.flows!.length).toBe(2);
    expect(grown.flows![0]).toBe(before.flows![0]);
    expect(grown.held!.id).toBe(12);
  });

  test("left out for anything else, it cannot be believed: the reply shows nothing", () => {
    const before = have();
    const other = scopeOf("you@example.com", "https://dingo.example.com", "key", 3);
    for (const [asked, holding, scoped, epoch] of [
      [null, held, scope, 3], // nothing was asked with
      [10, held, scope, 3], // an id that was not asked with
      [11, null, scope, 3], // nothing is held
      [11, { id: 10, scope }, scope, 3], // another one is held now
      [11, held, other, 3], // another account
      [11, held, scopeOf("me@example.com", "https://dingo.example.com", "key", 4), 4], // another sign-in
      [11, held, scope, 0], // no session epoch to scope by
    ] as const) expect(readLists(left, before, asked, holding, scoped, epoch)).toBeNull();
    expect(readLists({ ...left, reuse: "11" }, before, 11, held, scope, 3)).toBeNull();
    expect(readLists(left, { hours: null, flows: before.flows }, 11, held, scope, 3)).toBeNull();
    expect(readLists(left, { hours: before.hours, flows: null }, 11, held, scope, 3)).toBeNull();
  });

  test("an empty list is a list; no list and nothing left out is a native that predates them", () => {
    const before = have();
    const emptied = readLists({ ...left, baseline: 12, flows: [] }, before, 11, held, scope, 3)!;
    expect(emptied.flows).toEqual([]);
    expect(emptied.hours).toBe(before.hours);
    const old = readLists({}, before, null, null, scope, 0)!;
    expect(old.hours).toBeNull();
    expect(old.flows).toBeNull();
    expect(old.held).toBeNull();
  });

  test("a baseline is held only for lists that were read, and only when native says a session", () => {
    const before = have();
    expect(readLists({ baseline: 5, hours: [hour], flows: [row] }, before, null, null, scope, 3)!.held).toEqual({ id: 5, scope });
    expect(readLists({ baseline: 5, hours: [hour], flows: [row] }, before, null, null, scope, 0)!.held).toBeNull();
    expect(readLists({ baseline: 5, hours: [hour] }, before, null, null, scope, 3)!.held).toBeNull();
    expect(readLists({ hours: [hour], flows: [row] }, before, null, null, scope, 3)!.held).toBeNull();
    for (const bad of [0, -1, 1.5, "7", null, Number.NaN, 2 ** 60]) {
      expect(baselineId(bad)).toBeNull();
      expect(readLists({ baseline: bad, hours: [hour], flows: [row] }, before, null, null, scope, 3)!.held).toBeNull();
    }
    expect(baselineId(7)).toBe(7);
  });
});

// ── The client, with native's answers held back ───────────────────────────────────────────────────────────

const URL_ = "https://dingo.example.com";
const KEY = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
const ME = "me@example.com";
const IOS = { platform: "ios", width: 390, height: 844, locale: "zh-CN", safeArea: { top: 47, bottom: 34, left: 0, right: 0 }, clock: {} } as const;

type Patch = Record<string, unknown>;

interface Hand {
  id: number;
  action: string;
  answer(patch?: Patch): void;
  fail(message: string): void;
}

/** Native with ids and epochs. Requests it is told to hold wait until the test answers them, in any order. */
function stamped(initial: Patch = {}) {
  const wire: Record<string, unknown> = {
    configured: true,
    account: ME,
    state: "disconnected",
    uploaded: 0,
    downloaded: 0,
    connectedAt: null,
    revision: 3,
    reporting: false,
    diagnostics: false,
    error: null,
    serverUrl: URL_,
    serverKey: KEY,
    hasDefaultServer: true,
    isCustomServer: false,
    sessionEpoch: 3,
    ...initial,
  };
  let nextId = 1;
  const log: Record<string, unknown>[] = [];
  const holding = new Set<string>();
  const hands: Hand[] = [];
  const scripted: Patch[] = [];
  const snap = (id: number, patch: Patch = {}) => ({ kind: "snapshot", snapshot: { ...wire, requestId: id, ...patch } });
  const request = (req: Record<string, unknown>) => {
    const id = nextId++;
    log.push({ ...req, id });
    if (holding.has(String(req.action))) {
      return new Promise((resolve, reject) => {
        hands.push({
          id,
          action: String(req.action),
          answer: (patch) => resolve(snap(id, patch)),
          fail: (message) => reject(new Error(message)),
        });
      });
    }
    // A scripted answer is used once, for the next status request, and changes nothing in native.
    if (req.action === "status" && scripted.length > 0) return snap(id, scripted.shift());
    switch (req.action) {
      case "connect":
        wire.state = "connected";
        wire.connectedAt = Date.now();
        break;
      case "disconnect":
        wire.state = "disconnected";
        wire.connectedAt = null;
        break;
      case "sync":
        wire.revision = Number(wire.revision) + 1;
        break;
    }
    return snap(id);
  };
  return {
    wire,
    log,
    hold: (action: string) => holding.add(action),
    release: (action: string) => holding.delete(action),
    nextStatus: (patch: Patch) => scripted.push(patch),
    pending: (action: string) => hands.filter((h) => h.action === action),
    /** Answers everything held, as native would at last: the steps waiting for it can end. */
    drain: () => {
      holding.clear();
      for (const h of hands.splice(0)) h.answer();
    },
    count: (action: string) => log.filter((r) => r.action === action).length,
    modules: { "dingo-native": { "Dingo.request": request } },
  };
}

async function signedIn(initial: Patch = {}) {
  const native = stamped(initial);
  const app = await open("./App.tsx", { ...IOS, modules: native.modules });
  await app.waitFor("id:connect-toggle");
  return { app, native };
}

/** Real time for the app to act on what the test just did: a step waits for every request out to be answered, so these tests do not await such steps until the end. */
const settle = () => new Promise<void>((resolve) => setTimeout(resolve, 150));

describe("answers that come late", () => {
  test("a poll left out when the app went to the background does not cover the one made on return", async () => {
    const { app, native } = await signedIn();
    native.hold("status");
    const steps: Promise<void>[] = [app.clock!.runFor(2000)];
    await settle();
    expect(native.pending("status").length).toBe(1);
    steps.push(app.setLifecycle("background"));
    await settle();
    steps.push(app.setLifecycle("active"));
    await settle();
    expect(native.pending("status").length).toBe(2);
    const [old, fresh] = native.pending("status");
    fresh.answer({ state: "connected", connectedAt: Date.now(), uploaded: 10, downloaded: 20 });
    await settle();
    expect(app.texts()).toContain("已连接");
    old.answer({ state: "disconnected", connectedAt: null, uploaded: 0, downloaded: 0 });
    await settle();
    expect(app.texts()).toContain("已连接");
    native.drain();
    await Promise.all(steps);
  });

  test("an answer to a user action that is older than a poll shown meanwhile leaves the state, and the state is read again", async () => {
    const { app, native } = await signedIn();
    native.hold("connect");
    const steps: Promise<void>[] = [app.press("id:connect-toggle")];
    await settle();
    expect(native.pending("connect").length).toBe(1);
    native.wire.state = "connected";
    native.wire.connectedAt = Date.now();
    steps.push(app.clock!.runFor(2000));
    await settle();
    expect(app.texts()).toContain("已连接");
    const polls = native.count("status");
    native.pending("connect")[0].answer({ state: "connecting", connectedAt: null });
    await settle();
    expect(app.texts()).toContain("已连接");
    expect(app.texts()).not.toContain("正在连接…");
    steps.push(app.clock!.runFor(50));
    await settle();
    expect(native.count("status")).toBeGreaterThan(polls);
    native.drain();
    await Promise.all(steps);
  });

  test("an old answer to an action still shows its error, on the state that is shown", async () => {
    const { app, native } = await signedIn();
    native.hold("connect");
    const steps: Promise<void>[] = [app.press("id:connect-toggle")];
    await settle();
    native.wire.state = "connected";
    native.wire.connectedAt = Date.now();
    steps.push(app.clock!.runFor(2000));
    await settle();
    expect(app.texts()).toContain("已连接");
    native.pending("connect")[0].answer({ state: "connecting", connectedAt: null, error: "无法启动隧道", errorKind: "engine" });
    await settle();
    expect(app.texts()).toContain("已连接");
    native.drain();
    await Promise.all(steps);
    // The tunnel is up, so the banner (shown for a tunnel that failed) does not appear; the error is held on the state.
    expect(app.texts()).toContain("已连接");
  });

  test("an answer from before the session changed does not bring the old session back", async () => {
    const { app, native } = await signedIn();
    native.hold("connect");
    const steps: Promise<void>[] = [app.press("id:connect-toggle")];
    await settle();
    // Elsewhere the session was revoked: epoch 4, nobody signed in. No ids here: the epoch alone tells.
    native.wire.account = null;
    native.wire.sessionEpoch = 4;
    steps.push(app.clock!.runFor(2000));
    await settle();
    expect(app.shows("id:mobile-login")).toBe(true);
    native.pending("connect")[0].answer({ requestId: 0, sessionEpoch: 3, account: ME, state: "connected", connectedAt: Date.now() });
    await settle();
    expect(app.shows("id:mobile-login")).toBe(true);
    expect(app.shows("id:connect-toggle")).toBe(false);
    native.drain();
    await Promise.all(steps);
  });

  test("a newer session is taken at once, and what was said about the old account is not kept for the new one", async () => {
    const { app, native } = await signedIn();
    native.wire.error = "同步失败";
    await app.clock!.runFor(2000);
    await app.waitFor("id:overview-error");
    native.wire.error = null;
    await app.clock!.runFor(2000);
    // The tunnel is down and native has stopped saying it: the message is still being kept readable.
    expect(app.shows("id:overview-error")).toBe(true);
    native.wire.account = "other@example.com";
    native.wire.sessionEpoch = 4;
    await app.clock!.runFor(2000);
    expect(app.shows("id:overview-error")).toBe(false);
    expect(app.shows("id:connect-toggle")).toBe(true);
  });
});

describe("answers of a session that is gone", () => {
  test("an action's error from the old account is not shown on the new one, and the state is read again", async () => {
    const { app, native } = await signedIn();
    native.hold("connect");
    const steps: Promise<void>[] = [app.press("id:connect-toggle")];
    await settle();
    // Meanwhile another account signed in on this device (epoch 4).
    native.wire.account = "other@example.com";
    native.wire.sessionEpoch = 4;
    steps.push(app.clock!.runFor(2000));
    await settle();
    const polls = native.count("status");
    native.pending("connect")[0].answer({ requestId: 1, sessionEpoch: 3, account: ME, state: "disconnected", error: "旧账号的错误", errorKind: "network" });
    await settle();
    expect(app.texts()).not.toContain("旧账号的错误");
    steps.push(app.clock!.runFor(50));
    await settle();
    expect(native.count("status")).toBeGreaterThan(polls);
    native.drain();
    await Promise.all(steps);
    expect(app.texts()).not.toContain("旧账号的错误");
  });

  test("an old action's bridge failure after the session changed is not shown either", async () => {
    const { app, native } = await signedIn();
    native.hold("connect");
    const steps: Promise<void>[] = [app.press("id:connect-toggle")];
    await settle();
    native.wire.account = "other@example.com";
    native.wire.sessionEpoch = 4;
    steps.push(app.clock!.runFor(2000));
    await settle();
    native.pending("connect")[0].fail("旧账号的错误");
    await settle();
    expect(app.texts()).not.toContain("旧账号的错误");
    expect(app.shows("id:overview-error")).toBe(false);
    native.drain();
    await Promise.all(steps);
  });

  test("an old worker failure without an epoch stays out of the new session", async () => {
    const { app, native } = await signedIn();
    native.hold("connect");
    const steps: Promise<void>[] = [app.press("id:connect-toggle")];
    await settle();
    native.wire.sessionEpoch = 4;
    steps.push(app.clock!.runFor(2000));
    await settle();
    // A poll already in flight at the end of the action will be discarded. Reconciliation needs a fresh one.
    native.hold("status");
    steps.push(app.clock!.runFor(2000));
    await settle();
    expect(native.pending("status").length).toBe(1);
    const polls = native.count("status");
    native.release("status");
    native.pending("connect")[0].answer({ sessionEpoch: 0, account: null, state: "error", errorKind: "internal", error: "旧任务失败" });
    steps.push(app.clock!.runFor(50));
    await settle();
    expect(native.count("status")).toBeGreaterThan(polls);
    expect(app.shows("id:overview-error")).toBe(false);
    expect(app.shows("id:connect-toggle")).toBe(true);
    native.drain();
    await Promise.all(steps);
  });

  test("signing in again as the same account clears what was said and the traffic of the session before", async () => {
    const { app, native } = await signedIn();
    native.wire.error = "同步失败";
    await app.clock!.runFor(2000);
    await app.waitFor("id:overview-error");
    native.wire.error = null;
    await app.clock!.runFor(2000);
    expect(app.shows("id:overview-error")).toBe(true);
    // Same account, same service, a new session.
    native.wire.sessionEpoch = 4;
    await app.clock!.runFor(2000);
    expect(app.shows("id:overview-error")).toBe(false);
  });

  test("another public key on the same address clears the error held for the old one", async () => {
    const { app, native } = await signedIn();
    native.wire.error = "同步失败";
    await app.clock!.runFor(2000);
    await app.waitFor("id:overview-error");
    native.wire.error = null;
    native.wire.serverKey = "BBECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
    await app.clock!.runFor(2000);
    expect(app.shows("id:overview-error")).toBe(false);
  });
});

describe("the window while connecting", () => {
  test("a poll that says disconnected while connect runs still reads as connecting", async () => {
    const { app, native } = await signedIn();
    native.hold("connect");
    const steps: Promise<void>[] = [app.press("id:connect-toggle")];
    await settle();
    steps.push(app.clock!.runFor(2000));
    await settle();
    expect(app.texts()).toContain("正在连接…");
    native.drain();
    await Promise.all(steps);
  });

  test("a session revoked while connecting is shown at once, not hidden behind connecting", async () => {
    const { app, native } = await signedIn();
    native.hold("connect");
    const steps: Promise<void>[] = [app.press("id:connect-toggle")];
    await settle();
    native.wire.account = null;
    native.wire.sessionEpoch = 4;
    native.wire.state = "disconnected";
    steps.push(app.clock!.runFor(2000));
    await settle();
    expect(app.shows("id:mobile-login")).toBe(true);
    native.drain();
    await Promise.all(steps);
    expect(app.shows("id:mobile-login")).toBe(true);
  });

  test("a permanent failure of the same session is shown while connecting", async () => {
    const { app, native } = await signedIn();
    native.hold("connect");
    const steps: Promise<void>[] = [app.press("id:connect-toggle")];
    await settle();
    native.nextStatus({ state: "error", error: "凭据已过期", errorKind: "expired" });
    steps.push(app.clock!.runFor(2000));
    await settle();
    expect(app.texts()).toContain("凭据已过期");
    expect(app.texts()).not.toContain("正在连接…");
    native.drain();
    await Promise.all(steps);
  });

  test("connecting does not stick when native keeps failing after the action ended", async () => {
    const { app, native } = await signedIn();
    native.wire.state = "connecting";
    await app.clock!.runFor(2000);
    expect(app.texts()).toContain("正在连接…");
    native.wire.state = "error";
    native.wire.error = "无法启动隧道";
    native.wire.errorKind = "engine";
    await app.clock!.runFor(30_000);
    expect(app.texts()).toContain("无法启动隧道");
    expect(app.texts()).not.toContain("正在连接…");
  });
});

describe("what native says that is not an alarm", () => {
  test("a poll native calls stale is not shown, the next one is", async () => {
    const native = stamped();
    native.nextStatus({ account: null, error: "会话已变更", errorKind: "staleSession" });
    const app = await open("./App.tsx", { ...IOS, modules: native.modules });
    await app.waitFor("id:loading");
    expect(app.texts()).not.toContain("会话已变更");
    await app.clock!.runFor(2000);
    await app.waitFor("id:connect-toggle");
    expect(app.texts()).not.toContain("会话已变更");
  });

  test("a cancelled connect left in the first answer is no error", async () => {
    const native = stamped();
    native.nextStatus({ state: "disconnected", error: "连接已取消", errorKind: "cancelled" });
    const app = await open("./App.tsx", { ...IOS, modules: native.modules });
    await app.waitFor("id:connect-toggle");
    expect(app.shows("id:overview-error")).toBe(false);
    expect(app.texts()).not.toContain("连接已取消");
  });

  test("a failure that names no session shows its error and does not sign the user out", async () => {
    const { app, native } = await signedIn();
    native.nextStatus({ account: null, configured: true, state: "disconnected", error: "后台任务意外终止", errorKind: "internal", sessionEpoch: 0 });
    await app.clock!.runFor(2000);
    await app.waitFor("id:overview-error");
    expect(app.texts()).toContain("后台任务意外终止");
    expect(app.shows("id:connect-toggle")).toBe(true);
    expect(app.shows("id:mobile-login")).toBe(false);
  });

  test("a native without ids or epochs works as before", async () => {
    const { app, native } = await signedIn({ sessionEpoch: 0 });
    await app.press("id:connect-toggle");
    await app.waitFor("text:已连接");
    native.wire.state = "disconnected";
    native.wire.connectedAt = null;
    await app.clock!.runFor(2000);
    await app.waitFor("text:未连接");
  });
});

describe("the background", () => {
  test("no request and no timer run in the background; returning asks at once", async () => {
    const { app, native } = await signedIn();
    await app.setLifecycle("background");
    const before = native.count("status");
    await app.clock!.runFor(20_000);
    expect(native.count("status")).toBe(before);
    await app.setLifecycle("active");
    expect(native.count("status")).toBe(before + 1);
  });
});

describe("incremental lists", () => {
  const at = Date.now() - 5000;
  const row = (id: string) => ({ id, startedAt: at, endedAt: at + 1000, domain: "example.org", rule: "MATCH", policy: "Proxy", outbound: "node-a", uploaded: 10, downloaded: 2048, count: 1 });
  const hours = [{ at: Math.floor(at / 3_600_000) * 3_600_000, uploaded: 1, downloaded: 2 }];
  const full = (baseline: number, rows: string[] = ["r1"]) => ({ hours, flows: rows.map(row), baseline });
  /** What a poll that brings nothing new looks like: the lists are left out, as equal to those of `reuse`. */
  const quiet = (reuse: number, baseline = reuse) => ({ hours: undefined, flows: undefined, baseline, reuse });
  const asked = (native: ReturnType<typeof stamped>) => native.log.filter((r) => r.action === "status").map((r) => r.baseline);

  async function connected(first: Patch = full(11), initial: Patch = {}) {
    const native = stamped({ state: "connected", connectedAt: at, ...initial });
    native.nextStatus(first);
    const app = await open("./App.tsx", { ...IOS, modules: native.modules });
    await app.waitFor("id:connect-toggle");
    await app.keyboard.press("mod+2");
    await app.waitFor("id:flow-connections");
    return { app, native };
  }
  const poll = async (app: Awaited<ReturnType<typeof open>>, native: ReturnType<typeof stamped>, patch: Patch) => {
    native.nextStatus(patch);
    await app.clock!.runFor(2000);
  };

  test("the first poll asks for everything; the baseline native names is the one sent next, until it changes", async () => {
    const { app, native } = await connected();
    await poll(app, native, quiet(11));
    await poll(app, native, quiet(11));
    expect(app.shows("id:flow-connections")).toBe(true);
    await poll(app, native, { ...quiet(11, 12), flows: [row("r1"), row("r2")] });
    await poll(app, native, quiet(12));
    expect(asked(native)).toEqual([undefined, 11, 11, 11, 12]);
    expect(app.shows("id:flow-connections")).toBe(true);
  });

  test("a list that really is empty now is shown as empty, not as left out", async () => {
    const { app, native } = await connected();
    await poll(app, native, { ...quiet(11, 12), flows: [] });
    expect(app.shows("id:flow-connections")).toBe(false);
    await poll(app, native, quiet(12));
    expect(app.shows("id:flow-connections")).toBe(false);
    expect(asked(native)).toEqual([undefined, 11, 12]);
  });

  test("lists left out for a baseline that is not the held one are not shown, and the next poll asks for everything", async () => {
    const { app, native } = await connected();
    await poll(app, native, { ...quiet(99), state: "disconnected", connectedAt: null });
    // Not taken: the lists held stay, they are not replaced by lists the reply could not have.
    expect(app.shows("id:flow-connections")).toBe(true);
    await poll(app, native, full(21, ["r1", "r2"]));
    expect(asked(native)).toEqual([undefined, 11, undefined]);
    await poll(app, native, quiet(21));
    expect(asked(native)).toEqual([undefined, 11, undefined, 21]);
    expect(app.shows("id:flow-connections")).toBe(true);
  });

  test("lists left out for another sign-in, or by a native that names none, are not believed", async () => {
    const { app, native } = await connected();
    await poll(app, native, { ...quiet(11), sessionEpoch: 4 });
    await app.clock!.runFor(2000);
    expect(asked(native)).toEqual([undefined, 11, undefined]);
    // No epoch: the lists may be kept for identity, but nothing is named to ask with again.
    const second = await connected(full(21, ["r1", "r2"]), { sessionEpoch: 0 });
    await second.app.clock!.runFor(2000);
    await second.app.clock!.runFor(2000);
    expect(asked(second.native)).toEqual([undefined, undefined, undefined]);
  });

  test("an action's answer carries whole lists and no baseline, so the next poll asks for everything", async () => {
    const { app, native } = await connected();
    await poll(app, native, quiet(11));
    await app.keyboard.press("mod+1");
    await app.press("id:connect-toggle");
    await poll(app, native, full(31));
    expect(asked(native)).toEqual([undefined, 11, undefined]);
    await poll(app, native, quiet(31));
    expect(asked(native)).toEqual([undefined, 11, undefined, 31]);
  });

  test("an older poll answered after a newer one shows nothing and holds nothing", async () => {
    const { app, native } = await connected();
    native.hold("status");
    const steps: Promise<void>[] = [app.clock!.runFor(2000)];
    await settle();
    steps.push(app.setLifecycle("background"));
    await settle();
    steps.push(app.setLifecycle("active"));
    await settle();
    const [old, fresh] = native.pending("status");
    expect(asked(native).slice(-2)).toEqual([11, 11]);
    fresh.answer({ ...quiet(11, 12), flows: [row("r1"), row("r2")] });
    await settle();
    old.answer(quiet(11));
    await settle();
    native.release("status");
    steps.push(app.clock!.runFor(2000));
    await settle();
    native.drain();
    await Promise.all(steps);
    // What the old answer said changed nothing: the baseline held is the newer one.
    expect(asked(native).slice(-1)).toEqual([12]);
  });
});
